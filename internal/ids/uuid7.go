// Package ids generates and validates UUIDv7 identifiers (RFC 9562).
//
// Generated IDs are strictly increasing within a process. Within one
// millisecond, rand_b (62 bits) is incremented as a counter, carrying into
// rand_a (12 bits) and finally into the timestamp (RFC 9562 §6.2 method 2).
package ids

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

const (
	randAMask = 1<<12 - 1
	randBMask = 1<<62 - 1
)

var (
	mu     sync.Mutex
	lastMs int64
	randA  uint16
	randB  uint64
)

// New returns a new lowercase UUIDv7 string.
func New() string { return NewAt(time.Now()) }

// NewAt returns a UUIDv7 for time t (still monotonic process-wide).
func NewAt(t time.Time) string {
	mu.Lock()
	ms := t.UnixMilli()
	if ms <= lastMs {
		ms = lastMs
		randB = (randB + 1) & randBMask
		if randB == 0 {
			randA = (randA + 1) & randAMask
			if randA == 0 {
				ms++
				lastMs = ms
			}
		}
	} else {
		var r [10]byte
		if _, err := rand.Read(r[:]); err != nil {
			mu.Unlock()
			panic("ids: crypto/rand failure: " + err.Error())
		}
		randA = binary.BigEndian.Uint16(r[0:2]) & randAMask
		// Top bit of rand_b cleared: leaves 2^61 increments of headroom.
		randB = binary.BigEndian.Uint64(r[2:10]) & (randBMask >> 1)
		lastMs = ms
	}
	a, bb := randA, randB
	mu.Unlock()

	var b [16]byte
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	b[6] = 0x70 | byte(a>>8)
	b[7] = byte(a)
	binary.BigEndian.PutUint64(b[8:], bb)
	b[8] = 0x80 | (b[8] & 0x3f)
	return format(b)
}

func format(b [16]byte) string {
	var s [36]byte
	hex.Encode(s[0:8], b[0:4])
	s[8] = '-'
	hex.Encode(s[9:13], b[4:6])
	s[13] = '-'
	hex.Encode(s[14:18], b[6:8])
	s[18] = '-'
	hex.Encode(s[19:23], b[8:10])
	s[23] = '-'
	hex.Encode(s[24:], b[10:])
	return string(s[:])
}

// ErrInvalid is returned for malformed UUIDs.
var ErrInvalid = errors.New("invalid UUID")

// Parse validates canonical UUID text (lowercase only, as Synlibra emits) and
// returns the bytes.
func Parse(s string) ([16]byte, error) {
	var b [16]byte
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return b, ErrInvalid
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'F' {
			return b, ErrInvalid
		}
	}
	hexs := s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:]
	if _, err := hex.Decode(b[:], []byte(hexs)); err != nil {
		return b, ErrInvalid
	}
	return b, nil
}

// IsV7 reports whether s is a canonical UUID with version 7 and RFC variant.
func IsV7(s string) bool {
	b, err := Parse(s)
	if err != nil {
		return false
	}
	return b[6]>>4 == 7 && b[8]>>6 == 2
}

// IsUUID reports whether s is any syntactically valid canonical UUID.
func IsUUID(s string) bool { _, err := Parse(s); return err == nil }

// Time returns the millisecond timestamp embedded in a UUIDv7.
func Time(s string) (time.Time, error) {
	b, err := Parse(s)
	if err != nil {
		return time.Time{}, err
	}
	ms := int64(b[0])<<40 | int64(b[1])<<32 | int64(b[2])<<24 | int64(b[3])<<16 | int64(b[4])<<8 | int64(b[5])
	return time.UnixMilli(ms).UTC(), nil
}
