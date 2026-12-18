// Package ipc implements the local transport (API spec §2-3): length-prefixed
// framing, the Windows named-pipe and Unix-socket listeners with operating-
// system peer authentication, and a matching client dialer. It carries bytes
// only; protocol semantics live in internal/api.
package ipc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Limits (API spec §3.3).
const (
	MaxRequestBytes  = 1 << 20 // 1 MiB
	MaxResponseBytes = 4 << 20 // 4 MiB
)

// Frame errors. ErrFrameTooLarge and ErrFrameEmpty are protocol violations
// after which the stream cannot be resynchronized; the connection must close.
var (
	ErrFrameEmpty     = errors.New("zero-length frame")
	ErrFrameTooLarge  = errors.New("frame exceeds maximum size")
	ErrFrameTruncated = errors.New("connection closed during frame")
)

// FrameSizeError carries the announced length of an oversized frame.
type FrameSizeError struct {
	Length, Max uint32
}

func (e *FrameSizeError) Error() string {
	return fmt.Sprintf("frame length %d exceeds maximum %d", e.Length, e.Max)
}
func (e *FrameSizeError) Unwrap() error { return ErrFrameTooLarge }

// ReadFrame reads one frame. It never allocates more than max bytes: the
// length is checked before the payload buffer is created. io.EOF is returned
// only for a clean close between frames.
func ReadFrame(r io.Reader, max uint32) ([]byte, error) { return ReadFrameFunc(r, max, nil) }

// ReadFrameFunc is ReadFrame with a hook run after a valid header is read and
// before the body, so servers can switch from the idle deadline to a shorter
// per-frame deadline (slow-sender protection).
func ReadFrameFunc(r io.Reader, max uint32, afterHeader func()) ([]byte, error) {
	var hdr [4]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		if errors.Is(err, io.EOF) && n == 0 {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("%w (%w)", ErrFrameTruncated, err)
	}
	length := binary.BigEndian.Uint32(hdr[:])
	if length == 0 {
		return nil, ErrFrameEmpty
	}
	if length > max {
		return nil, &FrameSizeError{Length: length, Max: max}
	}
	if afterHeader != nil {
		afterHeader()
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("%w (%w)", ErrFrameTruncated, err)
	}
	return buf, nil
}

// WriteFrame writes one frame with a single Write call (header + payload), so
// concurrent writers can never interleave partial frames on a stream.
func WriteFrame(w io.Writer, payload []byte, max uint32) error {
	if len(payload) == 0 {
		return ErrFrameEmpty
	}
	if uint64(len(payload)) > uint64(max) {
		return &FrameSizeError{Length: uint32(min(uint64(len(payload)), 1<<32-1)), Max: max}
	}
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf, uint32(len(payload)))
	copy(buf[4:], payload)
	_, err := w.Write(buf)
	return err
}
