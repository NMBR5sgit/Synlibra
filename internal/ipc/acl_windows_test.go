//go:build windows

package ipc

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The pipe's effective DACL must be protected, deny network logons, and
// grant only the allowed user and LocalSystem (API spec §2.3).
func TestPipeDACL(t *testing.T) {
	ep := testEndpoint(t)
	l, err := Listen(ListenConfig{Endpoint: ep, AllowedUserIDs: []string{me(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}()
	// GetNamedSecurityInfo does not accept \\.\pipe\ paths; read the DACL
	// through a connected client handle (GENERIC_READ includes READ_CONTROL).
	cc, err := DialTimeout(ep, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(cc.(fder).Fd()), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String()
	t.Logf("pipe DACL: %s", s)
	for _, want := range []string{"D:P", "(D;;GA;;;NU)", "(A;;GA;;;" + me(t) + ")", "(A;;GA;;;SY)"} {
		// GA may be reported expanded as FA for file objects.
		if !strings.Contains(s, want) && !strings.Contains(s, strings.Replace(want, ";GA;", ";FA;", 1)) {
			t.Errorf("DACL %s missing %s", s, want)
		}
	}
	for _, bad := range []string{";;;WD)", ";;;BU)", ";;;AU)", ";;;AN)"} {
		if strings.Contains(s, bad) {
			t.Errorf("DACL %s grants broad group %s", s, bad)
		}
	}
	if _, err := pipeSDDL([]string{"not-a-sid"}); err == nil {
		t.Fatal("invalid SID accepted into SDDL")
	}
	if _, err := pipeSDDL([]string{"S-1-1-0)(A;;GA;;;WD"}); err == nil {
		t.Fatal("SDDL injection accepted")
	}
}
