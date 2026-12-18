//go:build !windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// UserIDNamespace mirrors platform.UserIDNamespace.
const UserIDNamespace = "unix.uid"

type sockListener struct {
	l        *net.UnixListener
	endpoint string
	allowed  []string
}

// secureDir creates/validates the socket directory: a real directory (not a
// symlink), owned by the current user, with no group/other permissions.
func secureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("socket directory is not a real directory")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return errors.New("socket directory is not owned by the current user")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Listen creates the Unix socket. An existing live socket means another
// process owns the endpoint (ErrEndpointInUse); a stale socket is removed.
// Non-socket files at the path are never deleted.
func Listen(c ListenConfig) (Listener, error) {
	if len(c.AllowedUserIDs) == 0 {
		return nil, errors.New("no allowed users")
	}
	if err := secureDir(filepath.Dir(c.Endpoint)); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(c.Endpoint); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, ErrEndpointInUse
		}
		if conn, err := net.DialTimeout("unix", c.Endpoint, 500*time.Millisecond); err == nil {
			conn.Close()
			return nil, ErrEndpointInUse
		}
		if err := os.Remove(c.Endpoint); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.Endpoint, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(c.Endpoint, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return &sockListener{l: l, endpoint: c.Endpoint, allowed: append([]string(nil), c.AllowedUserIDs...)}, nil
}

func (s *sockListener) Endpoint() string { return s.endpoint }
func (s *sockListener) Close() error     { return s.l.Close() }

func (s *sockListener) Accept() (*Conn, error) {
	c, err := s.l.AcceptUnix()
	if err != nil {
		return nil, err
	}
	uid, pid, err := connPeer(c)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: %v", ErrPeerRejected, err)
	}
	id := strconv.Itoa(uid)
	if !allowed(s.allowed, id) {
		c.Close()
		return nil, fmt.Errorf("%w: user not allowed", ErrPeerRejected)
	}
	return &Conn{Conn: c, Peer: Peer{UserID: id, Namespace: UserIDNamespace, PID: pid}}, nil
}

func connPeer(c *net.UnixConn) (uid, pid int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var perr error
	if cerr := raw.Control(func(fd uintptr) { uid, pid, perr = peerCred(int(fd)) }); cerr != nil {
		return 0, 0, cerr
	}
	return uid, pid, perr
}

// ErrServerUntrusted means the endpoint is served by a process that does not
// belong to the expected user (endpoint replacement).
var ErrServerUntrusted = errors.New("IPC server identity not trusted")

// Dial connects and verifies the server's peer credentials.
func Dial(ctx context.Context, endpoint string, trustedServerUIDs ...string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", endpoint)
	if err != nil {
		return nil, err
	}
	uid, _, err := connPeer(c.(*net.UnixConn))
	if err != nil || (uid != os.Getuid() && !allowed(trustedServerUIDs, strconv.Itoa(uid))) {
		c.Close()
		return nil, ErrServerUntrusted
	}
	return c, nil
}

// DialTimeout is Dial with a timeout.
func DialTimeout(endpoint string, d time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return Dial(ctx, endpoint)
}
