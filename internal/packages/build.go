package packages

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sort"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
)

// zipEpoch is the fixed entry timestamp, so identical inputs produce
// identical archives.
var zipEpoch = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

// BuildFile is one payload file of a package being built.
type BuildFile struct {
	Path string
	Role string
	// Open returns the content; Size and SHA256 must describe it.
	Open   func() (io.ReadCloser, error)
	Size   int64
	SHA256 string
}

// BytesFile is a BuildFile over an in-memory buffer.
func BytesFile(path, role string, b []byte) BuildFile {
	s := sha256.Sum256(b)
	return BuildFile{Path: path, Role: role, Size: int64(len(b)), SHA256: hex.EncodeToString(s[:]),
		Open: func() (io.ReadCloser, error) { return io.NopCloser(bytesReader(b)), nil }}
}

// BuildManifest returns the manifest tree (with manifest_digest) for the
// package metadata, resource inventory and files.
func BuildManifest(info PackageInfo, res []ResourceEntry, files []BuildFile) (map[string]any, string, error) {
	sort.Slice(res, func(i, j int) bool { return res[i].ResourceID < res[j].ResourceID })
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	rs := make([]any, len(res))
	for i, r := range res {
		rs[i] = map[string]any{"resource_id": r.ResourceID, "revision_id": r.RevisionID, "path": r.Path, "sha256": r.SHA256}
	}
	fs := make([]any, len(files))
	for i, f := range files {
		fs[i] = map[string]any{"path": f.Path, "sha256": f.SHA256, "size": f.Size, "role": f.Role}
	}
	feats := make([]any, len(info.RequiredFeatures))
	for i, f := range info.RequiredFeatures {
		feats[i] = f
	}
	tree := map[string]any{
		"format": FormatName, "format_version": FormatVersion,
		"package": map[string]any{"id": info.ID, "name": info.Name, "version": info.Version, "created_at": info.CreatedAt,
			"publisher":            map[string]any{"id": info.Publisher.ID, "name": info.Publisher.Name},
			"minimum_core_version": info.MinimumCoreVersion, "required_features": feats},
		"resources": rs, "files": fs,
	}
	// Round-trip through the strict decoder so the digest is computed over
	// exactly what a receiver parses (numbers as JSON numbers).
	b, err := canonjson.Marshal(tree)
	if err != nil {
		return nil, "", err
	}
	parsed, err := canonjson.Decode(b, 0)
	if err != nil {
		return nil, "", err
	}
	tree = parsed.(map[string]any)
	d, err := Digest(tree)
	if err != nil {
		return nil, "", err
	}
	tree["manifest_digest"] = d
	return tree, d, nil
}

// WriteArchive writes a package archive: manifest.json, optional
// manifest.sig, then the payload files in path order.
func WriteArchive(w io.Writer, manifest map[string]any, sig []byte, files []BuildFile) error {
	zw := zip.NewWriter(w)
	put := func(name string, method uint16, src io.Reader) error {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method, Modified: zipEpoch})
		if err != nil {
			return err
		}
		_, err = io.Copy(fw, src)
		return err
	}
	mb, err := canonjson.Marshal(manifest)
	if err != nil {
		return err
	}
	if err := put(ManifestName, zip.Deflate, bytesReader(mb)); err != nil {
		return err
	}
	if sig != nil {
		if err := put(SignatureName, zip.Deflate, bytesReader(sig)); err != nil {
			return err
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	for _, f := range files {
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = put(f.Path, zip.Deflate, rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return zw.Close()
}
