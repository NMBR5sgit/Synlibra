// Package packages implements the Synlibra package standard (RPS §3, §10-14):
// .synpkg archive inspection, manifest and inventory validation, Ed25519
// signatures with trust-anchor evaluation, staged atomic import (install /
// update or copy) with provenance, and self-validating export.
package packages

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
)

// Limits are receiver-side archive limits (RPS §3.3). A package cannot
// override them.
type Limits struct {
	CompressedSize int64
	TotalSize      int64
	FileSize       int64
	Files          int
	Resources      int
	PathBytes      int
	JSONBytes      int64
	JSONDepth      int
}

// DefaultLimits are the RPS §3.3 initial defaults.
var DefaultLimits = Limits{CompressedSize: 512 << 20, TotalSize: 1 << 30, FileSize: 256 << 20, Files: 10000,
	Resources: 2000, PathBytes: 512, JSONBytes: 8 << 20, JSONDepth: 64}

// Archive file names (RPS §3).
const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.sig"
)

// Check names reported in CORE.PACKAGE.INVALID details.
const (
	CheckArchive       = "archive"
	CheckPathRule      = "path"
	CheckLimits        = "limits"
	CheckManifest      = "manifest"
	CheckDigest        = "manifest_digest"
	CheckInventoryRule = "inventory"
	CheckIntegrity     = "file_integrity"
	CheckResource      = "resource"
	CheckSignature     = "signature"
	CheckDependency    = "dependency"
)

// invalid returns CORE.PACKAGE.INVALID naming the failed check.
func invalid(check, path, reason string) error {
	d := map[string]any{"check": check, "reason": reason}
	if path != "" {
		d["path"] = path
	}
	return errs.New(errs.PackageInvalid, "Package validation failed: "+reason).WithDetails(d)
}

// CheckPath enforces the archive path rules of RPS §3.3.
func CheckPath(p string, lim Limits) error {
	switch {
	case p == "":
		return errors.New("empty path")
	case len(p) > lim.PathBytes:
		return fmt.Errorf("path exceeds %d bytes", lim.PathBytes)
	case !utf8.ValidString(p):
		return errors.New("path is not valid UTF-8")
	case strings.ContainsAny(p, "\\:"):
		return errors.New("path contains a backslash, drive letter or stream separator")
	case strings.HasPrefix(p, "/"):
		return errors.New("absolute path")
	case !norm.NFC.IsNormalString(p):
		return errors.New("path is not in Unicode NFC")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return errors.New("path contains a control character")
		}
	}
	parts := strings.Split(strings.TrimSuffix(p, "/"), "/")
	for _, c := range parts {
		if c == "" || c == "." || c == ".." {
			return errors.New("path contains an empty, '.' or '..' component")
		}
	}
	return nil
}

// Archive is an inspected package archive: entry structure and limits have
// been checked; file contents are read and verified on demand.
type Archive struct {
	lim       Limits
	files     map[string]*zip.File
	Manifest  []byte
	Signature []byte
}

// Paths returns the payload file paths (every regular file except the
// manifest and signature).
func (a *Archive) Paths() []string {
	out := make([]string, 0, len(a.files))
	for p := range a.files {
		out = append(out, p)
	}
	return out
}

// Inspect performs archive inspection (RPS §12 phase 1).
func Inspect(r io.ReaderAt, size int64, lim Limits) (*Archive, error) {
	if size > lim.CompressedSize {
		return nil, invalid(CheckLimits, "", fmt.Sprintf("compressed package exceeds %d bytes", lim.CompressedSize))
	}
	zr, err := zip.NewReader(r, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, invalid(CheckArchive, "", "not a readable ZIP archive")
	}
	if len(zr.File) > lim.Files+2 {
		return nil, invalid(CheckLimits, "", fmt.Sprintf("archive has more than %d files", lim.Files))
	}
	a := &Archive{lim: lim, files: map[string]*zip.File{}}
	seen := map[string]bool{}
	folded := map[string]string{}
	var total uint64
	var manifest, sig *zip.File
	for _, f := range zr.File {
		name := f.Name
		if err := CheckPath(name, lim); err != nil {
			return nil, invalid(CheckPathRule, safePath(name), err.Error())
		}
		if seen[name] {
			return nil, invalid(CheckPathRule, name, "duplicate archive path")
		}
		seen[name] = true
		key := rules.Fold(strings.TrimSuffix(name, "/"))
		if prev, ok := folded[key]; ok {
			return nil, invalid(CheckPathRule, name, "path collides with "+prev+" on case-insensitive file systems")
		}
		folded[key] = name
		mode := f.Mode()
		if strings.HasSuffix(name, "/") {
			// Directory entries carry no content and are not payload files.
			if !mode.IsDir() || f.UncompressedSize64 != 0 {
				return nil, invalid(CheckArchive, name, "malformed directory entry")
			}
			continue
		}
		if !mode.IsRegular() {
			return nil, invalid(CheckArchive, name, "symbolic links, devices and other non-regular entries are not allowed")
		}
		if f.Flags&0x1 != 0 {
			return nil, invalid(CheckArchive, name, "encrypted entries are not allowed")
		}
		if f.Method != zip.Store && f.Method != zip.Deflate {
			return nil, invalid(CheckArchive, name, "unsupported compression method")
		}
		if f.UncompressedSize64 > uint64(lim.FileSize) {
			return nil, invalid(CheckLimits, name, fmt.Sprintf("file exceeds %d bytes", lim.FileSize))
		}
		total += f.UncompressedSize64
		if total > uint64(lim.TotalSize) {
			return nil, invalid(CheckLimits, "", fmt.Sprintf("total decompressed size exceeds %d bytes", lim.TotalSize))
		}
		switch name {
		case ManifestName:
			manifest = f
		case SignatureName:
			sig = f
		default:
			a.files[name] = f
		}
	}
	if len(a.files) > lim.Files {
		return nil, invalid(CheckLimits, "", fmt.Sprintf("archive has more than %d files", lim.Files))
	}
	// Directory entries must not shadow files ("a" and "a/").
	for p := range a.files {
		if seen[p+"/"] {
			return nil, invalid(CheckPathRule, p, "a file and a directory share this path")
		}
	}
	if manifest == nil {
		return nil, invalid(CheckManifest, "", "manifest.json is missing")
	}
	if a.Manifest, err = readLimited(manifest, lim.JSONBytes); err != nil {
		return nil, invalid(CheckIntegrity, ManifestName, err.Error())
	}
	if sig != nil {
		if a.Signature, err = readLimited(sig, 64<<10); err != nil {
			return nil, invalid(CheckIntegrity, SignatureName, err.Error())
		}
	}
	return a, nil
}

// safePath bounds and sanitizes a rejected path for error details.
func safePath(p string) string {
	p = strings.ToValidUTF8(p, "?")
	p = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, p)
	if len(p) > 256 {
		p = p[:256]
	}
	return p
}

// readLimited reads an entry fully, failing if its real decompressed size
// exceeds max or differs from the declared size (archive bombs lie about
// sizes; the decompressor's own size and CRC checks also apply).
func readLimited(f *zip.File, max int64) ([]byte, error) {
	if f.UncompressedSize64 > uint64(max) {
		return nil, fmt.Errorf("file exceeds %d bytes", max)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, errors.New("entry cannot be opened")
	}
	defer rc.Close()
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(rc, max+1))
	if err != nil {
		return nil, errors.New("entry cannot be decompressed or fails its checksum")
	}
	if n > max || uint64(n) != f.UncompressedSize64 {
		return nil, errors.New("decompressed size differs from the declared size")
	}
	return buf.Bytes(), nil
}

// Read returns a payload file's bytes (bounded by the JSON limit; for
// resource documents).
func (a *Archive) Read(p string) ([]byte, error) {
	f, ok := a.files[p]
	if !ok {
		return nil, invalid(CheckInventoryRule, p, "declared file is missing from the archive")
	}
	b, err := readLimited(f, a.lim.JSONBytes)
	if err != nil {
		return nil, invalid(CheckIntegrity, p, err.Error())
	}
	return b, nil
}

// Open streams a payload file, verifying while reading that it decompresses
// to exactly size bytes. The caller checks the digest.
func (a *Archive) Open(p string) (io.ReadCloser, int64, error) {
	f, ok := a.files[p]
	if !ok {
		return nil, 0, invalid(CheckInventoryRule, p, "declared file is missing from the archive")
	}
	rc, err := f.Open()
	if err != nil {
		return nil, 0, invalid(CheckIntegrity, p, "entry cannot be opened")
	}
	return rc, int64(f.UncompressedSize64), nil
}

// Digest hashes a payload file and returns its SHA-256 and real size.
func (a *Archive) Digest(p string) (string, int64, error) {
	rc, declared, err := a.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(rc, a.lim.FileSize+1))
	if err != nil {
		return "", 0, invalid(CheckIntegrity, p, "entry cannot be decompressed or fails its checksum")
	}
	if n != declared || n > a.lim.FileSize {
		return "", 0, invalid(CheckIntegrity, p, "decompressed size differs from the declared size")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
