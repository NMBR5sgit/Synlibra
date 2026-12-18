package blobs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestPutReadVerifyDedup(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("hello synlibra")
	h, err := s.PutBytes(data)
	if err != nil || h != digest(data) {
		t.Fatalf("%s %v", h, err)
	}
	p, _ := s.Path(h)
	if want := filepath.Join(s.Root(), "sha256", h[0:2], h[2:4], h); p != want {
		t.Fatalf("path %s", p)
	}
	got, err := s.Read(h, 0)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
	if h2, err := s.PutBytes(data); err != nil || h2 != h {
		t.Fatal("dedup failed", err)
	}
	list, _ := s.List()
	if len(list) != 1 {
		t.Fatalf("list %v", list)
	}
	tmp, _ := os.ReadDir(s.TempDir())
	if len(tmp) != 0 {
		t.Fatal("temp files left behind")
	}
}

func TestHashAndSizeMismatch(t *testing.T) {
	s, _ := Open(t.TempDir())
	_, _, err := s.Put(strings.NewReader("abc"), strings.Repeat("0", 64), -1, 0)
	if errs.CodeOf(err) != errs.BlobCorrupt {
		t.Fatalf("got %v", err)
	}
	_, _, err = s.Put(strings.NewReader("abc"), "", 4, 0)
	if errs.CodeOf(err) != errs.BlobCorrupt {
		t.Fatalf("got %v", err)
	}
	_, _, err = s.Put(strings.NewReader("abcdef"), "", -1, 3)
	if errs.CodeOf(err) != errs.TransferTooLarge {
		t.Fatalf("got %v", err)
	}
	if l, _ := s.List(); len(l) != 0 {
		t.Fatal("rejected content stored")
	}
}

func TestCorruptionDetectedAndNotOverwritten(t *testing.T) {
	s, _ := Open(t.TempDir())
	data := []byte("payload")
	h, _ := s.PutBytes(data)
	p, _ := s.Path(h)
	os.WriteFile(p, []byte("tampered"), 0o600)
	if errs.CodeOf(s.Verify(h)) != errs.BlobCorrupt {
		t.Fatal("corruption not detected")
	}
	if _, err := s.Read(h, 0); errs.CodeOf(err) != errs.BlobCorrupt {
		t.Fatal("corrupt read accepted")
	}
	if _, err := s.PutBytes(data); err == nil {
		t.Fatal("corrupt blob silently replaced")
	}
}

func TestMissingAndInvalidDigest(t *testing.T) {
	s, _ := Open(t.TempDir())
	if _, err := s.Read(strings.Repeat("a", 64), 0); errs.CodeOf(err) != errs.BlobMissing {
		t.Fatalf("got %v", err)
	}
	for _, bad := range []string{"", "../../etc/passwd", strings.Repeat("A", 64), strings.Repeat("a", 63)} {
		if _, err := s.Path(bad); err == nil {
			t.Errorf("accepted digest %q", bad)
		}
	}
}

func TestConcurrentIdenticalPuts(t *testing.T) {
	s, _ := Open(t.TempDir())
	data := bytes.Repeat([]byte("x"), 1<<16)
	var wg sync.WaitGroup
	errc := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := s.PutBytes(data); errc <- err }()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Verify(digest(data)); err != nil {
		t.Fatal(err)
	}
}
