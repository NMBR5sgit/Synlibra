//go:build !windows && !linux && !darwin

package ipc

import "errors"

// Unsupported platforms fail closed: no peer identity, no connection.
func peerCred(fd int) (uid, pid int, err error) {
	return 0, 0, errors.New("peer credentials unsupported on this platform")
}
