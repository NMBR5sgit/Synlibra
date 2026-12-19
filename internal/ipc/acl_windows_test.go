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
	// GA may be reported expanded as FA for file objects.
	has := func(want string) bool {
		return strings.Contains(s, want) || strings.Contains(s, strings.Replace(want, ";GA;", ";FA;", 1))
	}
	for _, want := range []string{"D:P", "(D;;GA;;;NU)", "(A;;GA;;;SY)"} {
		if !has(want) {
			t.Errorf("DACL %s missing %s", s, want)
		}
	}
	// The user ACE's trustee is the SID passed to Listen, but Windows renders
	// the local administrator account (RID 500) with the SDDL alias LA instead
	// of the raw SID — CI Windows runners execute the job as that account —
	// so accept either rendering of the same principal.
	user := me(t)
	if !has("(A;;GA;;;"+user+")") && !(strings.HasSuffix(user, "-500") && has("(A;;GA;;;LA)")) {
		t.Errorf("DACL %s missing an allow ACE for user %s", s, user)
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
