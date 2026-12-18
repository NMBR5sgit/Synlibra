//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// UserIDNamespace mirrors platform.UserIDNamespace (ipc must not import platform
// consumers; the constant is duplicated and checked in tests).
const UserIDNamespace = "windows.sid"

type pipeListener struct {
	l        net.Listener
	endpoint string
	allowed  []string
}

func validSID(s string) bool {
	_, err := windows.StringToSid(s)
	return err == nil && strings.HasPrefix(s, "S-1-")
}

// pipeSDDL builds the protected DACL: deny network logons, allow the listed
// users and LocalSystem. Inheritance is disabled (P).
func pipeSDDL(sids []string) (string, error) {
	var b strings.Builder
	b.WriteString("D:P(D;;GA;;;NU)")
	for _, s := range sids {
		if !validSID(s) {
			return "", fmt.Errorf("invalid SID %q", s)
		}
		b.WriteString("(A;;GA;;;" + s + ")")
	}
	b.WriteString("(A;;GA;;;SY)")
	return b.String(), nil
}

// Listen creates the named pipe. go-winio creates the first instance with
// FILE_FLAG_FIRST_PIPE_INSTANCE and PIPE_REJECT_REMOTE_CLIENTS, so if any other
// process already owns the name, Listen fails with ErrEndpointInUse.
func Listen(c ListenConfig) (Listener, error) {
	if len(c.AllowedUserIDs) == 0 {
		return nil, errors.New("no allowed users")
	}
	sddl, err := pipeSDDL(c.AllowedUserIDs)
	if err != nil {
		return nil, err
	}
	l, err := winio.ListenPipe(c.Endpoint, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, ErrEndpointInUse
		}
		return nil, err
	}
	return &pipeListener{l: l, endpoint: c.Endpoint, allowed: append([]string(nil), c.AllowedUserIDs...)}, nil
}

func (p *pipeListener) Endpoint() string { return p.endpoint }
func (p *pipeListener) Close() error     { return p.l.Close() }

type fder interface{ Fd() uintptr }

func (p *pipeListener) Accept() (*Conn, error) {
	c, err := p.l.Accept()
	if err != nil {
		return nil, err
	}
	f, ok := c.(fder)
	if !ok {
		c.Close()
		return nil, fmt.Errorf("%w: pipe handle unavailable", ErrPeerRejected)
	}
	h := windows.Handle(f.Fd())
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(h, &pid); err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: client process unknown", ErrPeerRejected)
	}
	sid, err := processUserSID(pid, func() (uint32, error) {
		var again uint32
		err := windows.GetNamedPipeClientProcessId(h, &again)
		return again, err
	})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: %v", ErrPeerRejected, err)
	}
	if !allowed(p.allowed, sid) {
		c.Close()
		return nil, fmt.Errorf("%w: user not allowed", ErrPeerRejected)
	}
	return &Conn{Conn: c, Peer: Peer{UserID: sid, Namespace: UserIDNamespace, PID: int(pid)}}, nil
}

// processUserSID returns the token user SID of pid. recheck is called after the
// process handle is open (which pins the PID) to defeat PID-reuse races.
func processUserSID(pid uint32, recheck func() (uint32, error)) (string, error) {
	ph, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", errors.New("client process cannot be opened")
	}
	defer windows.CloseHandle(ph)
	if recheck != nil {
		if again, err := recheck(); err != nil || again != pid {
			return "", errors.New("client process changed during authentication")
		}
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(ph, windows.TOKEN_QUERY, &tok); err != nil {
		return "", errors.New("client token cannot be opened")
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", errors.New("client token user unavailable")
	}
	return u.User.Sid.String(), nil
}

// ErrServerUntrusted means the endpoint is served by a process that does not
// belong to the expected user (endpoint replacement).
var ErrServerUntrusted = errors.New("IPC server identity not trusted")

// Dial connects to the Core endpoint and verifies that the server process
// runs as the current user (or one of trustedServerSIDs). The client uses the
// anonymous impersonation level so a rogue server cannot impersonate it.
func Dial(ctx context.Context, endpoint string, trustedServerSIDs ...string) (net.Conn, error) {
	c, err := winio.DialPipeContext(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	f, ok := c.(fder)
	if !ok {
		c.Close()
		return nil, ErrServerUntrusted
	}
	h := windows.Handle(f.Fd())
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		c.Close()
		return nil, ErrServerUntrusted
	}
	sid, err := processUserSID(pid, func() (uint32, error) {
		var again uint32
		err := windows.GetNamedPipeServerProcessId(h, &again)
		return again, err
	})
	if err != nil {
		c.Close()
		return nil, ErrServerUntrusted
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		c.Close()
		return nil, err
	}
	if sid != me.User.Sid.String() && !allowed(trustedServerSIDs, sid) {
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
