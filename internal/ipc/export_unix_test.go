//go:build !windows

package ipc

func (s *sockListener) setAllowed(a []string) { s.allowed = a }
