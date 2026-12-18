package ipc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/platform"
)

func TestFramingRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	for _, msg := range []string{"a", `{"x":1}`, string(bytes.Repeat([]byte("z"), 70000))} {
		if err := WriteFrame(&buf, []byte(msg), MaxRequestBytes); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int{1, 7, 70000} {
		b, err := ReadFrame(&buf, MaxRequestBytes)
		if err != nil || len(b) != want {
			t.Fatalf("len %d err %v", len(b), err)
		}
	}
	if _, err := ReadFrame(&buf, MaxRequestBytes); err != io.EOF {
		t.Fatalf("clean EOF expected, got %v", err)
	}
}

func TestFramingRejections(t *testing.T) {
	hdr := func(n uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, n); return b }
	if _, err := ReadFrame(bytes.NewReader(hdr(0)), MaxRequestBytes); !errors.Is(err, ErrFrameEmpty) {
		t.Fatalf("zero: %v", err)
	}
	// An oversized announcement must be rejected without reading/allocating the body.
	if _, err := ReadFrame(bytes.NewReader(hdr(MaxRequestBytes+1)), MaxRequestBytes); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversize: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader(hdr(0xFFFFFFFF)), MaxRequestBytes); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("max uint32: %v", err)
	}
	// Truncated header and truncated body.
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0}), MaxRequestBytes); !errors.Is(err, ErrFrameTruncated) {
		t.Fatalf("short header: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader(append(hdr(10), 'a', 'b')), MaxRequestBytes); !errors.Is(err, ErrFrameTruncated) {
		t.Fatalf("short body: %v", err)
	}
	if err := WriteFrame(io.Discard, nil, MaxRequestBytes); !errors.Is(err, ErrFrameEmpty) {
		t.Fatal(err)
	}
	if err := WriteFrame(io.Discard, make([]byte, 11), 10); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
}

func TestNamespaceMatchesPlatform(t *testing.T) {
	if UserIDNamespace != platform.UserIDNamespace {
		t.Fatalf("%s != %s", UserIDNamespace, platform.UserIDNamespace)
	}
}

func testEndpoint(t *testing.T) string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\synlibra-test-` + ids.New()
	}
	// Short path: sun_path is limited to ~104 bytes.
	dir, err := os.MkdirTemp("/tmp", "syn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "run", "c.sock")
}

func me(t *testing.T) string {
	id, err := platform.CurrentUserID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestListenAcceptPeerIdentity(t *testing.T) {
	ep := testEndpoint(t)
	l, err := Listen(ListenConfig{Endpoint: ep, AllowedUserIDs: []string{me(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type res struct {
		c   *Conn
		err error
	}
	ch := make(chan res, 1)
	go func() { c, err := l.Accept(); ch <- res{c, err} }()
	cc, err := DialTimeout(ep, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.c.Close()
	if r.c.Peer.UserID != me(t) || r.c.Peer.Namespace != platform.UserIDNamespace {
		t.Fatalf("peer %+v", r.c.Peer)
	}
	if r.c.Peer.PID != os.Getpid() && runtime.GOOS != "darwin" {
		t.Fatalf("peer pid %d want %d", r.c.Peer.PID, os.Getpid())
	}
	// Bytes flow both ways, multiple frames on one connection.
	for i := 0; i < 3; i++ {
		msg := []byte(fmt.Sprintf("ping-%d", i))
		if err := WriteFrame(cc, msg, MaxRequestBytes); err != nil {
			t.Fatal(err)
		}
		got, err := ReadFrame(r.c, MaxRequestBytes)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%q %v", got, err)
		}
		if err := WriteFrame(r.c, append([]byte("pong-"), got...), MaxResponseBytes); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadFrame(cc, MaxResponseBytes); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEndpointInUse(t *testing.T) {
	ep := testEndpoint(t)
	l, err := Listen(ListenConfig{Endpoint: ep, AllowedUserIDs: []string{me(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := Listen(ListenConfig{Endpoint: ep, AllowedUserIDs: []string{me(t)}}); !errors.Is(err, ErrEndpointInUse) {
		t.Fatalf("second listener: %v", err)
	}
}

func TestPeerNotAllowedRejected(t *testing.T) {
	ep := testEndpoint(t)
	other := "S-1-5-21-1-2-3-1001" // a syntactically valid SID that is not us
	if runtime.GOOS != "windows" {
		other = "4242424"
	}
	// The pipe DACL must still let us connect for the accept-time check to be
	// exercised, so allow both; then accept-time filtering rejects us when the
	// allowed list excludes the caller.
	l, err := Listen(ListenConfig{Endpoint: ep, AllowedUserIDs: []string{other, me(t)}})
	if err != nil {
		t.Fatal(err)
	}
	pl := l
	switch v := pl.(type) {
	case interface{ setAllowed([]string) }:
		v.setAllowed([]string{other})
	default:
		t.Fatalf("listener %T cannot restrict allowed list", pl)
	}
	defer l.Close()
	ch := make(chan error, 1)
	go func() { _, err := l.Accept(); ch <- err }()
	cc, err := DialTimeout(ep, 5*time.Second)
	if err == nil {
		defer cc.Close()
		// Server closes the connection: reads return EOF/error.
		cc.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, rerr := ReadFrame(cc, MaxResponseBytes); rerr == nil {
			t.Fatal("rejected peer received data")
		}
	}
	if aerr := <-ch; !errors.Is(aerr, ErrPeerRejected) {
		t.Fatalf("accept: %v", aerr)
	}
}

func TestDialNoServer(t *testing.T) {
	if _, err := DialTimeout(testEndpoint(t), 300*time.Millisecond); err == nil {
		t.Fatal("dial to absent endpoint succeeded")
	}
}
