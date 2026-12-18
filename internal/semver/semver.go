// Package semver implements Semantic Versioning 2.0.0 parsing, precedence and
// the dependency version-constraint grammar used by resources (RPS §5.3, §8;
// MATCH §5.8). Comparison is semantic, never lexicographic.
//
// Constraint grammar (docs/SPEC_RECONCILIATION.md R-15):
//
//	constraint  = "*" | comparator *( " " comparator )   ; all must hold
//	comparator  = [ "=" | ">" | ">=" | "<" | "<=" | "^" | "~" ] version
//
// Versions in constraints are full MAJOR.MINOR.PATCH versions. "^1.2.3" is
// ">=1.2.3 <2.0.0" (for 0.x: "^0.2.3" is ">=0.2.3 <0.3.0", "^0.0.3" is
// ">=0.0.3 <0.0.4"); "~1.2.3" is ">=1.2.3 <1.3.0". A pre-release version
// satisfies a constraint only if some comparator names a pre-release of the
// same MAJOR.MINOR.PATCH (so "^1.0.0" never selects "2.0.0-beta").
package semver

import (
	"errors"
	"strconv"
	"strings"
)

// MaxLength bounds version and constraint strings (RPS §17.1).
const MaxLength = 128

// ErrInvalid is returned for malformed versions and constraints.
var ErrInvalid = errors.New("invalid semantic version")

// Version is a parsed SemVer 2.0.0 version. Build metadata is kept but
// ignored for precedence.
type Version struct {
	Major, Minor, Patch uint64
	Pre                 []string
	Build               string
}

// Parse parses a strict SemVer 2.0.0 string (no "v" prefix, no partials).
func Parse(s string) (Version, error) {
	var v Version
	if s == "" || len(s) > MaxLength {
		return v, ErrInvalid
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		v.Build = s[i+1:]
		s = s[:i]
		if !validIdents(v.Build, false) {
			return Version{}, ErrInvalid
		}
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre := s[i+1:]
		s = s[:i]
		if !validIdents(pre, true) {
			return Version{}, ErrInvalid
		}
		v.Pre = strings.Split(pre, ".")
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, ErrInvalid
	}
	nums := [3]*uint64{&v.Major, &v.Minor, &v.Patch}
	for i, p := range parts {
		n, ok := numeric(p)
		if !ok {
			return Version{}, ErrInvalid
		}
		*nums[i] = n
	}
	return v, nil
}

// Valid reports whether s is a strict SemVer 2.0.0 version.
func Valid(s string) bool { _, err := Parse(s); return err == nil }

func numeric(p string) (uint64, bool) {
	if p == "" || (len(p) > 1 && p[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(p, 10, 64)
	return n, err == nil
}

// validIdents checks dot-separated identifiers of [0-9A-Za-z-]; numeric
// pre-release identifiers must not have leading zeros.
func validIdents(s string, pre bool) bool {
	if s == "" {
		return false
	}
	for _, id := range strings.Split(s, ".") {
		if id == "" {
			return false
		}
		allDigits := true
		for i := 0; i < len(id); i++ {
			c := id[i]
			switch {
			case c >= '0' && c <= '9':
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
				allDigits = false
			default:
				return false
			}
		}
		if pre && allDigits && len(id) > 1 && id[0] == '0' {
			return false
		}
	}
	return true
}

// Compare returns -1, 0 or 1 by SemVer precedence (build metadata ignored).
func Compare(a, b Version) int {
	for _, p := range [][2]uint64{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a.Pre) == 0 && len(b.Pre) == 0:
		return 0
	case len(a.Pre) == 0:
		return 1 // a release has higher precedence than its pre-releases
	case len(b.Pre) == 0:
		return -1
	}
	for i := 0; i < len(a.Pre) && i < len(b.Pre); i++ {
		if c := compareIdent(a.Pre[i], b.Pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a.Pre) < len(b.Pre):
		return -1
	case len(a.Pre) > len(b.Pre):
		return 1
	}
	return 0
}

func compareIdent(a, b string) int {
	an, aNum := numeric(a)
	bn, bNum := numeric(b)
	switch {
	case aNum && bNum:
		switch {
		case an < bn:
			return -1
		case an > bn:
			return 1
		}
		return 0
	case aNum:
		return -1 // numeric identifiers sort before alphanumeric ones
	case bNum:
		return 1
	}
	return strings.Compare(a, b)
}

type comparator struct {
	op string // =, >, >=, <, <=
	v  Version
}

// Constraint is a parsed version constraint.
type Constraint struct {
	any  bool
	cmps []comparator
	// preTuples are MAJOR.MINOR.PATCH tuples whose pre-releases may match.
	preTuples [][3]uint64
}

// ParseConstraint parses the constraint grammar documented above.
func ParseConstraint(s string) (Constraint, error) {
	var c Constraint
	if s == "" || len(s) > MaxLength {
		return c, ErrInvalid
	}
	if s == "*" {
		c.any = true
		return c, nil
	}
	for _, f := range strings.Split(s, " ") {
		if f == "" {
			return Constraint{}, ErrInvalid // exactly one space between comparators
		}
		op := ""
		for _, o := range []string{">=", "<=", ">", "<", "=", "^", "~"} {
			if strings.HasPrefix(f, o) {
				op, f = o, f[len(o):]
				break
			}
		}
		v, err := Parse(f)
		if err != nil {
			return Constraint{}, ErrInvalid
		}
		if len(v.Pre) > 0 {
			c.preTuples = append(c.preTuples, [3]uint64{v.Major, v.Minor, v.Patch})
		}
		switch op {
		case "", "=":
			c.cmps = append(c.cmps, comparator{"=", v})
		case "^":
			var hi Version
			switch {
			case v.Major > 0:
				hi = Version{Major: v.Major + 1}
			case v.Minor > 0:
				hi = Version{Minor: v.Minor + 1}
			default:
				hi = Version{Patch: v.Patch + 1}
			}
			hi.Pre = []string{"0"} // exclude pre-releases of the upper bound
			c.cmps = append(c.cmps, comparator{">=", v}, comparator{"<", hi})
		case "~":
			c.cmps = append(c.cmps, comparator{">=", v}, comparator{"<", Version{Major: v.Major, Minor: v.Minor + 1, Pre: []string{"0"}}})
		default:
			c.cmps = append(c.cmps, comparator{op, v})
		}
	}
	return c, nil
}

// ValidConstraint reports whether s parses as a constraint.
func ValidConstraint(s string) bool { _, err := ParseConstraint(s); return err == nil }

// Satisfies reports whether v satisfies c.
func (c Constraint) Satisfies(v Version) bool {
	if len(v.Pre) > 0 {
		allowed := false
		for _, t := range c.preTuples {
			if t == [3]uint64{v.Major, v.Minor, v.Patch} {
				allowed = true
			}
		}
		if !allowed {
			return false
		}
	}
	if c.any {
		return true
	}
	for _, cm := range c.cmps {
		r := Compare(v, cm.v)
		ok := false
		switch cm.op {
		case "=":
			ok = r == 0
		case ">":
			ok = r > 0
		case ">=":
			ok = r >= 0
		case "<":
			ok = r < 0
		case "<=":
			ok = r <= 0
		}
		if !ok {
			return false
		}
	}
	return true
}

// SatisfiesString parses both sides; invalid input never satisfies.
func SatisfiesString(version, constraint string) bool {
	v, err := Parse(version)
	if err != nil {
		return false
	}
	c, err := ParseConstraint(constraint)
	if err != nil {
		return false
	}
	return c.Satisfies(v)
}

// CompareStrings compares two version strings; ok is false if either is not
// a valid SemVer 2.0.0 version.
func CompareStrings(a, b string) (cmp int, ok bool) {
	va, err := Parse(a)
	if err != nil {
		return 0, false
	}
	vb, err := Parse(b)
	if err != nil {
		return 0, false
	}
	return Compare(va, vb), true
}
