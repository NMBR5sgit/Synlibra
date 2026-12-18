package semver

import (
	"sort"
	"testing"
)

func TestParse(t *testing.T) {
	good := []string{"0.0.0", "1.2.3", "10.20.30", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0.3.7", "1.0.0-x.7.z.92",
		"1.0.0+20130313144700", "1.0.0-beta+exp.sha.5114f85", "1.0.0-x-y-z.--"}
	for _, s := range good {
		if !Valid(s) {
			t.Errorf("%q should be valid", s)
		}
	}
	bad := []string{"", "1", "1.2", "1.2.3.4", "v1.2.3", "01.2.3", "1.02.3", "1.2.03", "1.2.3-", "1.2.3-01", "1.2.3-a..b",
		"1.2.3+", "1.2.3+a+b", " 1.2.3", "1.2.3 ", "1.2.-3", "1.2.3-ß", "99999999999999999999.0.0"}
	for _, s := range bad {
		if Valid(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

// SemVer 2.0.0 §11 example ordering.
func TestPrecedence(t *testing.T) {
	order := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
		"1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "2.0.0", "10.0.0"}
	vs := make([]Version, len(order))
	for i, s := range order {
		vs[i], _ = Parse(s)
	}
	shuffled := append([]Version(nil), vs...)
	for i, j := 0, len(shuffled)-1; i < j; i, j = i+1, j-1 {
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	}
	sort.Slice(shuffled, func(i, j int) bool { return Compare(shuffled[i], shuffled[j]) < 0 })
	for i := range vs {
		if Compare(shuffled[i], vs[i]) != 0 {
			t.Fatalf("position %d: got %+v want %s", i, shuffled[i], order[i])
		}
	}
	a, _ := Parse("1.0.0+a")
	b, _ := Parse("1.0.0+b")
	if Compare(a, b) != 0 {
		t.Fatal("build metadata must not affect precedence")
	}
	// Not lexicographic.
	x, _ := Parse("1.10.0")
	y, _ := Parse("1.9.0")
	if Compare(x, y) <= 0 {
		t.Fatal("1.10.0 must be greater than 1.9.0")
	}
}

func TestConstraints(t *testing.T) {
	cases := []struct {
		c, v string
		want bool
	}{
		{"*", "0.0.1", true},
		{"*", "1.0.0-beta", false},
		{"1.2.3", "1.2.3", true},
		{"=1.2.3", "1.2.4", false},
		{"^1.2.0", "1.9.9", true},
		{"^1.2.0", "2.0.0", false},
		{"^1.2.0", "1.1.9", false},
		{"^1.2.0", "2.0.0-beta", false},
		{"^0.2.3", "0.2.9", true},
		{"^0.2.3", "0.3.0", false},
		{"^0.0.3", "0.0.4", false},
		{"~1.2.3", "1.2.9", true},
		{"~1.2.3", "1.3.0", false},
		{">=1.0.0 <2.0.0", "1.5.0", true},
		{">=1.0.0 <2.0.0", "2.0.0", false},
		{">1.0.0", "1.0.0", false},
		{"<=1.0.0", "1.0.0", true},
		{">=1.0.0-beta", "1.0.0-rc.1", true},
		{">=1.0.0-beta", "1.0.1-rc.1", false},
		{"^1.0.0", "1.10.0", true},
	}
	for _, c := range cases {
		if got := SatisfiesString(c.v, c.c); got != c.want {
			t.Errorf("%q satisfies %q = %v want %v", c.v, c.c, got, c.want)
		}
	}
	for _, bad := range []string{"", "^1.2", ">= 1.0.0", "1.0.0  2.0.0", "1.0.0 || 2.0.0", "x", "latest", ">=v1.0.0"} {
		if ValidConstraint(bad) {
			t.Errorf("constraint %q should be invalid", bad)
		}
	}
	if SatisfiesString("bogus", "*") {
		t.Fatal("invalid version must never satisfy")
	}
}
