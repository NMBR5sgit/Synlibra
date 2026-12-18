// Package blobs implements the content-addressed blob store
// (DB spec §2.2, §10): <root>/sha256/ab/cd/<sha256>.
//
// Write protocol: hash while streaming into a temp file under <root>/tmp,
// fsync, verify digest and size, then atomically rename into place. Paths are
// derived only from validated digests, never from caller-supplied names.
package blobs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

// Store is a blob directory.
type Store struct {
	root string
	// commit serializes the check-then-rename step per digest stripe. Without
	// it two identical concurrent puts could both rename onto the address
	// while a third verifies it; on Windows the replacing rename makes that
	// open fail with a sharing violation. Cross-process races cannot occur:
	// Core holds the exclusive data-directory lock.
	commit [64]sync.Mutex
}

// Open prepares the store directories.
func Open(root string) (*Store, error) {
	for _, d := range []string{root, filepath.Join(root, "sha256"), filepath.Join(root, "tmp")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, errs.Wrap(errs.DBIOFailure, "blob store cannot be created", err)
		}
	}
	return &Store{root: root}, nil
}

// Root returns the store root.
func (s *Store) Root() string { return s.root }

// ValidDigest reports whether h is 64 lowercase hex characters.
func ValidDigest(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// RelPath returns the content-addressed relative path for a digest.
func RelPath(h string) (string, error) {
	if !ValidDigest(h) {
		return "", errs.New(errs.BlobCorrupt, "invalid content digest")
	}
	return filepath.Join("sha256", h[0:2], h[2:4], h), nil
}

// Path returns the absolute path for a validated digest.
func (s *Store) Path(h string) (string, error) {
	rel, err := RelPath(h)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.root, rel), nil
}

// Put streams r into the store. If expectHash is non-empty the content must
// match it; expectSize < 0 disables the size check. Returns digest and size.
// Existing identical blobs are deduplicated (never overwritten).
func (s *Store) Put(r io.Reader, expectHash string, expectSize int64, maxSize int64) (string, int64, error) {
	if expectHash != "" && !ValidDigest(expectHash) {
		return "", 0, errs.New(errs.BlobCorrupt, "invalid expected digest")
	}
	tmp, err := os.CreateTemp(filepath.Join(s.root, "tmp"), "put-*.tmp")
	if err != nil {
		return "", 0, errs.Wrap(errs.DBIOFailure, "temporary blob cannot be created", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if tmp != nil {
			tmp.Close()
		}
		os.Remove(tmpName) // no-op after successful rename
	}()
	h := sha256.New()
	var src io.Reader = r
	if maxSize > 0 {
		src = io.LimitReader(r, maxSize+1)
	}
	n, err := io.Copy(io.MultiWriter(tmp, h), src)
	if err != nil {
		return "", 0, errs.Wrap(errs.DBIOFailure, "blob cannot be written", err)
	}
	if maxSize > 0 && n > maxSize {
		return "", 0, errs.New(errs.TransferTooLarge, "content exceeds the maximum size")
	}
	if err := tmp.Sync(); err != nil {
		return "", 0, errs.Wrap(errs.DBIOFailure, "blob cannot be flushed", err)
	}
	if err := tmp.Close(); err != nil {
		return "", 0, errs.Wrap(errs.DBIOFailure, "blob cannot be closed", err)
	}
	tmp = nil
	digest := hex.EncodeToString(h.Sum(nil))
	if expectHash != "" && digest != expectHash {
		return "", 0, errs.New(errs.BlobCorrupt, "content digest does not match").WithDetails(map[string]any{"expected": expectHash, "actual": digest})
	}
	if expectSize >= 0 && n != expectSize {
		return "", 0, errs.New(errs.BlobCorrupt, "content size does not match")
	}
	final, _ := s.Path(digest)
	mu := &s.commit[int(h.Sum(nil)[0])%len(s.commit)]
	mu.Lock()
	defer mu.Unlock()
	if fi, err := os.Lstat(final); err == nil {
		if fi.Mode().IsRegular() && fi.Size() == n {
			err := s.Verify(digest)
			if err == nil {
				return digest, n, nil // dedup
			}
			if errs.CodeOf(err) != errs.BlobCorrupt {
				return "", 0, err // I/O problem, not evidence of corruption
			}
		}
		// A corrupt or unexpected file occupies the path: never overwrite in place.
		return "", 0, errs.New(errs.BlobCorrupt, "existing blob at content address failed verification")
	}
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return "", 0, errs.Wrap(errs.DBIOFailure, "blob directory cannot be created", err)
	}
	if err := os.Rename(tmpName, final); err != nil {
		if _, statErr := os.Stat(final); statErr == nil && s.Verify(digest) == nil {
			return digest, n, nil // concurrent identical writer won
		}
		return "", 0, errs.Wrap(errs.DBIOFailure, "blob cannot be committed", err)
	}
	syncDir(filepath.Dir(final))
	return digest, n, nil
}

// PutBytes is Put for an in-memory buffer.
func (s *Store) PutBytes(b []byte) (string, error) {
	h, _, err := s.Put(strings.NewReader(string(b)), "", int64(len(b)), 0)
	return h, err
}

// Open returns a reader for a blob without verification.
func (s *Store) OpenBlob(h string) (*os.File, error) {
	p, err := s.Path(h)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errs.New(errs.BlobMissing, "")
		}
		return nil, errs.Wrap(errs.DBIOFailure, "blob cannot be accessed", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errs.New(errs.BlobCorrupt, "blob is not a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, errs.Wrap(errs.DBIOFailure, "blob cannot be opened", err)
	}
	return f, nil
}

// Read returns the verified content of a blob.
func (s *Store) Read(h string, maxSize int64) ([]byte, error) {
	f, err := s.OpenBlob(h)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var src io.Reader = f
	if maxSize > 0 {
		src = io.LimitReader(f, maxSize+1)
	}
	b, err := io.ReadAll(src)
	if err != nil {
		return nil, errs.Wrap(errs.DBIOFailure, "blob cannot be read", err)
	}
	if maxSize > 0 && int64(len(b)) > maxSize {
		return nil, errs.New(errs.APIMessageTooLarge, "content exceeds the inline limit")
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != h {
		return nil, errs.New(errs.BlobCorrupt, "")
	}
	return b, nil
}

// Verify re-hashes a blob.
func (s *Store) Verify(h string) error {
	f, err := s.OpenBlob(h)
	if err != nil {
		return err
	}
	defer f.Close()
	d := sha256.New()
	if _, err := io.Copy(d, f); err != nil {
		return errs.Wrap(errs.DBIOFailure, "blob cannot be read", err)
	}
	if hex.EncodeToString(d.Sum(nil)) != h {
		return errs.New(errs.BlobCorrupt, "")
	}
	return nil
}

// Exists reports whether a blob file is present.
func (s *Store) Exists(h string) bool {
	p, err := s.Path(h)
	if err != nil {
		return false
	}
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

// Size returns the on-disk size of a blob file.
func (s *Store) Size(h string) (int64, bool) {
	p, err := s.Path(h)
	if err != nil {
		return 0, false
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return 0, false
	}
	return fi.Size(), true
}

// Remove deletes a blob file (GC only; the caller must have recorded pending_delete).
func (s *Store) Remove(h string) error {
	p, err := s.Path(h)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errs.Wrap(errs.DBIOFailure, "blob cannot be removed", err)
	}
	return nil
}

// List enumerates all digests present on disk (for recovery scans).
func (s *Store) List() ([]string, error) {
	var out []string
	base := filepath.Join(s.root, "sha256")
	err := filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil // never follow
		}
		if d.Type().IsRegular() && ValidDigest(d.Name()) {
			rel, _ := RelPath(d.Name())
			if filepath.Join(s.root, rel) == p {
				out = append(out, d.Name())
			}
		}
		return nil
	})
	return out, err
}

// CleanTemp removes abandoned temporary files older than age.
func (s *Store) CleanTemp(age time.Duration) (int, error) {
	dir := filepath.Join(s.root, "tmp")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		if time.Since(info.ModTime()) >= age {
			if os.Remove(filepath.Join(dir, e.Name())) == nil {
				n++
			}
		}
	}
	return n, nil
}

// TempDir returns the store's temporary directory (transfers stage here so
// renames stay on one filesystem).
func (s *Store) TempDir() string { return filepath.Join(s.root, "tmp") }

func syncDir(dir string) {
	if f, err := os.Open(dir); err == nil {
		_ = f.Sync()
		f.Close()
	}
}

// String implements fmt.Stringer without exposing paths.
func (s *Store) String() string { return fmt.Sprintf("blobs.Store(%d)", len(s.root)) }
