// Package archtest enforces the module dependency direction documented in
// docs/ARCHITECTURE.md §4. It parses import declarations of every Go file in
// the module (tests excluded) and fails on any upward or forbidden import.
package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/NMBR5sgit/Synlibra/"

// rank: a package may import only packages of equal or lower rank.
var rank = map[string]int{
	"internal/errs": 0, "internal/ids": 0, "internal/clock": 0, "internal/canonjson": 0,
	"internal/platform": 0, "internal/logging": 0, "internal/semver": 0, "internal/features": 0, "internal/lexmatch": 0,
	"internal/config":  1,
	"internal/storage": 2, "internal/storage/blobs": 2,
	"internal/identity": 3, "internal/authorization": 3, "internal/audit": 3,
	"internal/resources": 4, "internal/dependencies": 4, "internal/rules": 4, "internal/packages": 4, "internal/evaluation": 4,
	"internal/policy": 4, "internal/acknowledgments": 4, "internal/transfers": 4, "internal/ipc": 4,
	"internal/api": 5, "internal/sync": 5,
	"internal/core": 6,
	"cmd":           7,
}

// sqlOwners are the only packages allowed to touch SQL drivers (DB spec §16).
var sqlOwners = map[string]bool{"internal/storage": true}

var agentkitAllowed = []string{"internal/api/protocol", "internal/ipc", "internal/errs"}

func repoRoot(t *testing.T) string {
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// rankOf finds the longest registered prefix of pkg.
func rankOf(pkg string) (int, bool) {
	best, r, ok := -1, 0, false
	for p, v := range rank {
		if (pkg == p || strings.HasPrefix(pkg, p+"/")) && len(p) > best {
			best, r, ok = len(p), v, true
		}
	}
	return r, ok
}

func TestRankOf(t *testing.T) {
	cases := map[string]int{"internal/storage/blobs": 2, "internal/storage": 2, "internal/api/protocol": 5, "cmd/synlibra-core": 7}
	for p, want := range cases {
		if got, ok := rankOf(p); !ok || got != want {
			t.Errorf("rankOf(%s) = %d,%v want %d", p, got, ok, want)
		}
	}
	if _, ok := rankOf("internal/unknownpkg"); ok {
		t.Error("unknown package ranked")
	}
}

func TestDependencyDirection(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	checked := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			n := d.Name()
			if n == ".git" || n == "docs" || n == "testdata" || n == ".planning" || n == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, filepath.Dir(path))
		pkg := filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		checked++
		from, known := rankOf(pkg)
		isAgentkit := pkg == "internal/agentkit" || strings.HasPrefix(pkg, "internal/agentkit/")
		if !known && !isAgentkit && pkg != "internal/archtest" {
			t.Errorf("%s: package has no layer in archtest rank table; add it (and to ARCHITECTURE.md)", pkg)
		}
		for _, imp := range f.Imports {
			ip, _ := strconv.Unquote(imp.Path.Value)
			if (ip == "database/sql" || strings.HasPrefix(ip, "modernc.org/sqlite")) && !sqlOwners[pkg] {
				t.Errorf("%s imports %s: only internal/storage may issue SQL", path, ip)
			}
			if !strings.HasPrefix(ip, module) {
				continue
			}
			target := strings.TrimPrefix(ip, module)
			if isAgentkit {
				ok := strings.HasPrefix(target, "internal/agentkit")
				for _, a := range agentkitAllowed {
					ok = ok || target == a || strings.HasPrefix(target, a+"/")
				}
				if !ok {
					t.Errorf("%s: agentkit may not import %s", path, target)
				}
				continue
			}
			to, ok := rankOf(target)
			if !ok {
				continue // reported when that package is visited
			}
			if to > from {
				t.Errorf("%s (layer %d) imports higher layer %s (layer %d)", pkg, from, target, to)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("no files checked")
	}
}

// forbiddenListeners are calls that would open a network listener. The
// initial implementation must not expose TCP/UDP (API spec §2.1, handoff
// Phase 3 acceptance): local IPC only, via internal/ipc (Unix sockets and
// Windows named pipes).
var forbiddenListeners = map[string]bool{
	"net.Listen": true, "net.ListenTCP": true, "net.ListenUDP": true, "net.ListenPacket": true,
	"net.ListenIP": true, "net.ListenMulticastUDP": true, "net.FileListener": true,
	"http.ListenAndServe": true, "http.ListenAndServeTLS": true, "http.Serve": true, "http.ServeTLS": true,
	"tls.Listen": true,
}

func TestNoNetworkListeners(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	files := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "docs" || n == "testdata" || n == ".planning" || n == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		files++
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && forbiddenListeners[x.Name+"."+sel.Sel.Name] {
				t.Errorf("%s: %s.%s opens a network listener; only internal/ipc local transports are allowed",
					fset.Position(sel.Pos()), x.Name, sel.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil || files == 0 {
		t.Fatalf("walk: %v (%d files)", err, files)
	}
}
