//go:build windows

package ipc

func (p *pipeListener) setAllowed(a []string) { p.allowed = a }
