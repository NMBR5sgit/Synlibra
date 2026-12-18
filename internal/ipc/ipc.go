package ipc

import (
	"errors"
	"net"
)

// Peer is the operating-system identity of a connected client, established by
// the transport (never by anything the client sends).
type Peer struct {
	// UserID is the Windows user SID or the Unix uid, in the namespace below.
	UserID string
	// Namespace matches platform.UserIDNamespace ("windows.sid" / "unix.uid").
	Namespace string
	// PID of the client process when the OS reports it (0 otherwise).
	PID int
}

// Conn is an accepted, peer-authenticated connection.
type Conn struct {
	net.Conn
	Peer Peer
}

// ListenConfig configures Listen.
type ListenConfig struct {
	Endpoint string
	// AllowedUserIDs are the OS identities permitted to connect. The owner
	// of the Core process must be included by the caller. Connections from any
	// other identity are rejected at accept time.
	AllowedUserIDs []string
}

// ErrEndpointInUse means another process already owns the endpoint (possible
// squatting/replacement attempt). Core must refuse to start (API spec §24).
var ErrEndpointInUse = errors.New("IPC endpoint is already in use")

// ErrPeerRejected is returned by Accept for a connection whose OS identity is
// not allowed; the connection has already been closed. Callers keep accepting.
var ErrPeerRejected = errors.New("peer identity not permitted")

// Listener accepts authenticated connections.
type Listener interface {
	// Accept returns the next connection. ErrPeerRejected is non-fatal.
	Accept() (*Conn, error)
	Close() error
	Endpoint() string
}

func allowed(list []string, id string) bool {
	for _, a := range list {
		if a == id {
			return true
		}
	}
	return false
}
