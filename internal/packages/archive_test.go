package packages

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
)

const factPayload = `{"fact":{"fact_id":"example.product.default_timeout","value":30,"value_type":"integer","unit":"seconds",
	"description":"Default timeout.","validity":{"effective_from":null,"effective_until":null}}}`

const stamp = "2026-12-18T12:00:00.000Z"

func authored(name, deps, attachments string) string {
	return `{"format":"synlibra.resource","format_version":"1.0.0","resource":{"type":"fact","name":"` + name + `",
		"description":"A concise description.","version":"1.0.0","publisher":{"id":"example.publisher","name":"Example Publisher"},
		"tags":["example"],"license":{"spdx":"MIT","url":null},
		"compatibility":{"minimum_core_version":"1.0.0","maximum_core_version":null,"required_features":["resource.revisions"]}},
		"dependencies":` + deps + `,"attachments":` + attachments + `,"payload":` + factPayload + `}`
}

func depOn(target string, required bool) string {
	r := "false"
	if required {
		r = "true"
	}
	return `[{"resource_id":"` + target + `","version_constraint":"^1.0.0","required":` + r + `,"pinned_revision_id":null}]`
}

func attachmentRef(data []byte) (string, string) {
	s := sha256.Sum256(data)
	sha := hex.EncodeToString(s[:])
	return sha, `[{"name":"a.bin","path":"blobs/sha256/` + sha[:2] + `/` + sha[2:4] + `/` + sha + `","sha256":"` + sha +
		`","size":` + itoa(len(data)) + `,"media_type":"application/octet-stream","required":true}]`
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// fx builds packages for tests through the production builder.
type fx struct {
	t     *testing.T
	info  PackageInfo
	res   []ResourceEntry
	files []BuildFile
}

func newFx(t *testing.T) *fx {
	return &fx{t: t, info: PackageInfo{ID: ids.New(), Name: "Test package", Version: "1.0.0", CreatedAt: stamp,
		Publisher: Publisher{ID: "example.publisher", Name: "Example Publisher"}, MinimumCoreVersion: "1.0.0", RequiredFeatures: []string{}}}
}

// add renders an authored document with managed identity into the package.
func (f *fx) add(id, doc string) (revision string) {
	f.t.Helper()
	raw, err := canonjson.Decode([]byte(doc), 0)
	if err != nil {
		f.t.Fatal(err)
	}
	rev := ids.New()
	full := resources.Render(raw.(map[string]any), resources.Managed{ID: id, RevisionID: rev, RevisionSequence: 3, CreatedAt: stamp, UpdatedAt: stamp})
	b, err := canonjson.Marshal(full)
	if err != nil {
		f.t.Fatal(err)
	}
	p := "resources/" + id + "/resource.json"
	bf := BytesFile(p, RoleResource, b)
	f.files = append(f.files, bf)
	f.res = append(f.res, ResourceEntry{ResourceID: id, RevisionID: rev, Path: p, SHA256: bf.SHA256})
	return rev
}

func (f *fx) attach(data []byte) {
	s := sha256.Sum256(data)
	sha := hex.EncodeToString(s[:])
	f.files = append(f.files, BytesFile("blobs/sha256/"+sha[:2]+"/"+sha[2:4]+"/"+sha, RoleAttachment, data))
}

func (f *fx) manifest() (map[string]any, string) {
	f.t.Helper()
	m, d, err := BuildManifest(f.info, append([]ResourceEntry{}, f.res...), append([]BuildFile{}, f.files...))
	if err != nil {
		f.t.Fatal(err)
	}
	return m, d
}

func (f *fx) bytes(s *Signer) []byte {
	f.t.Helper()
	m, d := f.manifest()
	var sig []byte
	if s != nil {
		var err error
		if sig, err = s.Sign(m, d); err != nil {
			f.t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := WriteArchive(&buf, m, sig, append([]BuildFile{}, f.files...)); err != nil {
		f.t.Fatal(err)
	}
	return buf.Bytes()
}

// rawEntry is an archive entry written without the builder's checks.
type rawEntry struct {
	name string
	data []byte
	mode os.FileMode
}

func rawZip(t *testing.T, entries ...rawEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(e.data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// entries lists the archive written by the builder, for tampering.
func (f *fx) entries(s *Signer) []rawEntry { return unzip(f.t, f.bytes(s)) }

// unzip lists an archive's entries with their content.
func unzip(t *testing.T, b []byte) []rawEntry {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var out []rawEntry
	for _, z := range zr.File {
		rc, _ := z.Open()
		d, _ := io.ReadAll(rc)
		rc.Close()
		out = append(out, rawEntry{name: z.Name, data: d})
	}
	return out
}

func manifestBytes(t *testing.T, m map[string]any) []byte {
	b, err := canonjson.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func supportsAll(f string) bool { return resources.NewValidator(nil).Supports(f) }

// validate runs the stateless validation phases (archive, manifest,
// inventory and integrity).
func validate(b []byte, lim Limits) error {
	a, err := Inspect(bytes.NewReader(b), int64(len(b)), lim)
	if err != nil {
		return err
	}
	m, _, err := ParseManifest(a.Manifest, lim, supportsAll)
	if err != nil {
		return err
	}
	_, err = CheckInventory(a, m)
	return err
}

func check(t *testing.T, name string, err error, want string) {
	t.Helper()
	var e *errs.E
	if !errors.As(err, &e) || e.Code != errs.PackageInvalid {
		t.Fatalf("%s: want CORE.PACKAGE.INVALID, got %v", name, err)
	}
	if e.Details["check"] != want {
		t.Fatalf("%s: want check %q, got %v (%s)", name, want, e.Details["check"], e.Message)
	}
}

func basicFx(t *testing.T) (*fx, []byte) {
	f := newFx(t)
	data := []byte("attachment bytes")
	_, ref := attachmentRef(data)
	f.add(ids.New(), authored("A", `[]`, ref))
	f.attach(data)
	return f, data
}

func TestValidUnsignedPackage(t *testing.T) {
	f, _ := basicFx(t)
	b := f.bytes(nil)
	if err := validate(b, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	// Deterministic: identical inputs give identical archives.
	if !bytes.Equal(b, f.bytes(nil)) {
		t.Fatal("archive is not deterministic")
	}
}

func TestTamperedPackagesAreRejected(t *testing.T) {
	f, _ := basicFx(t)
	base := f.entries(nil)
	find := func(es []rawEntry, prefix string) int {
		for i, e := range es {
			if strings.HasPrefix(e.name, prefix) {
				return i
			}
		}
		t.Fatalf("no entry %s", prefix)
		return -1
	}
	clone := func() []rawEntry {
		out := make([]rawEntry, len(base))
		for i, e := range base {
			out[i] = rawEntry{name: e.name, data: append([]byte{}, e.data...)}
		}
		return out
	}
	mutManifest := func(fn func(m map[string]any), redigest bool) []byte {
		es := clone()
		i := find(es, ManifestName)
		raw, _ := canonjson.Decode(es[i].data, 0)
		m := raw.(map[string]any)
		fn(m)
		if redigest {
			d, _ := Digest(m)
			m["manifest_digest"] = d
		}
		es[i].data = manifestBytes(t, m)
		return rawZip(t, es...)
	}
	files := func(m map[string]any) []any { return m["files"].([]any) }

	cases := []struct {
		name  string
		pkg   []byte
		check string
	}{
		{"modified manifest", mutManifest(func(m map[string]any) { m["package"].(map[string]any)["name"] = "Changed" }, false), CheckDigest},
		{"incorrect manifest digest", mutManifest(func(m map[string]any) { m["manifest_digest"] = strings.Repeat("0", 64) }, false), CheckDigest},
		{"modified resource document", func() []byte {
			es := clone()
			i := find(es, "resources/")
			es[i].data = bytes.Replace(es[i].data, []byte(`"A"`), []byte(`"B"`), 1)
			return rawZip(t, es...)
		}(), CheckIntegrity},
		{"modified attachment", func() []byte {
			es := clone()
			i := find(es, "blobs/")
			es[i].data[0] ^= 1
			return rawZip(t, es...)
		}(), CheckIntegrity},
		{"missing inventoried file", func() []byte {
			es := clone()
			i := find(es, "blobs/")
			return rawZip(t, append(es[:i], es[i+1:]...)...)
		}(), CheckInventoryRule},
		{"undeclared archive file", rawZip(t, append(clone(), rawEntry{name: "extra.txt", data: []byte("x")})...), CheckInventoryRule},
		{"incorrect resource inventory", mutManifest(func(m map[string]any) {
			m["resources"].([]any)[0].(map[string]any)["sha256"] = strings.Repeat("1", 64)
		}, true), CheckInventoryRule},
		{"missing resource file", mutManifest(func(m map[string]any) {
			id := ids.New()
			m["resources"] = append(m["resources"].([]any), map[string]any{"resource_id": id, "revision_id": ids.New(),
				"path": "resources/" + id + "/resource.json", "sha256": strings.Repeat("2", 64)})
		}, true), CheckInventoryRule},
		{"extra resource file", func() []byte {
			es := clone()
			id := ids.New()
			extra := []byte(`{}`)
			s := sha256.Sum256(extra)
			es = append(es, rawEntry{name: "resources/" + id + "/resource.json", data: extra})
			i := find(es, ManifestName)
			raw, _ := canonjson.Decode(es[i].data, 0)
			m := raw.(map[string]any)
			m["files"] = append(files(m), map[string]any{"path": "resources/" + id + "/resource.json", "sha256": hex.EncodeToString(s[:]), "size": 2, "role": "resource"})
			d, _ := Digest(m)
			m["manifest_digest"] = d
			es[i].data = manifestBytes(t, m)
			return rawZip(t, es...)
		}(), CheckInventoryRule},
		{"attachment re-declared as payload (stateless phase accepts)", mutManifest(func(m map[string]any) {
			for _, x := range files(m) {
				if e := x.(map[string]any); e["role"] == "attachment" {
					e["role"] = "payload"
				}
			}
		}, true), ""},
		{"unknown manifest property", mutManifest(func(m map[string]any) { m["x"] = 1 }, true), CheckManifest},
		{"unsupported format version", mutManifest(func(m map[string]any) { m["format_version"] = "2.0.0" }, true), CheckManifest},
		{"unknown mandatory feature", mutManifest(func(m map[string]any) {
			m["package"].(map[string]any)["required_features"] = []any{"vendor.unknown"}
		}, true), CheckManifest},
		{"newer core required", mutManifest(func(m map[string]any) { m["package"].(map[string]any)["minimum_core_version"] = "9.0.0" }, true), CheckManifest},
		{"invalid package id", mutManifest(func(m map[string]any) { m["package"].(map[string]any)["id"] = "not-a-uuid" }, true), CheckManifest},
		{"missing manifest", rawZip(t, clone()[1:]...), CheckManifest},
	}
	for _, c := range cases {
		err := validate(c.pkg, DefaultLimits)
		if c.check == "" {
			// A payload file with role payload is allowed, but the resource's
			// attachment reference then has no attachment file. That is
			// caught when resource documents are checked (service tests).
			if err != nil {
				t.Fatalf("%s: unexpected %v", c.name, err)
			}
			continue
		}
		check(t, c.name, err, c.check)
	}
}

func TestArchivePathRules(t *testing.T) {
	m := rawEntry{name: ManifestName, data: []byte(`{}`)}
	cases := []struct {
		name    string
		entries []rawEntry
		check   string
	}{
		{"path traversal", []rawEntry{m, {name: "resources/../../evil", data: []byte("x")}}, CheckPathRule},
		{"absolute path", []rawEntry{m, {name: "/etc/passwd", data: []byte("x")}}, CheckPathRule},
		{"backslash", []rawEntry{m, {name: `a\b`, data: []byte("x")}}, CheckPathRule},
		{"drive letter", []rawEntry{m, {name: "C:/x", data: []byte("x")}}, CheckPathRule},
		{"control character", []rawEntry{m, {name: "a\x01b", data: []byte("x")}}, CheckPathRule},
		{"not NFC", []rawEntry{m, {name: "cafe\u0301.txt", data: []byte("x")}}, CheckPathRule},
		{"duplicate path", []rawEntry{m, {name: "a.txt", data: []byte("x")}, {name: "a.txt", data: []byte("y")}}, CheckPathRule},
		{"duplicate normalized path", []rawEntry{m, {name: "caf\u00e9.txt", data: []byte("x")}, {name: "CAF\u00c9.txt", data: []byte("y")}}, CheckPathRule},
		{"duplicate case-insensitive path", []rawEntry{m, {name: "Readme.txt", data: []byte("x")}, {name: "README.TXT", data: []byte("y")}}, CheckPathRule},
		{"symbolic link", []rawEntry{m, {name: "link", data: []byte("/etc/passwd"), mode: os.ModeSymlink | 0o777}}, CheckArchive},
		{"file and directory share a path", []rawEntry{m, {name: "a", data: []byte("x")}, {name: "a/", mode: os.ModeDir | 0o755}}, CheckPathRule},
	}
	for _, c := range cases {
		b := rawZip(t, c.entries...)
		_, err := Inspect(bytes.NewReader(b), int64(len(b)), DefaultLimits)
		check(t, c.name, err, c.check)
	}
	if _, err := Inspect(bytes.NewReader([]byte("not a zip")), 9, DefaultLimits); err == nil {
		t.Fatal("non-ZIP accepted")
	}
}

// bomb writes an entry whose header understates its decompressed size.
func bomb(t *testing.T, declared uint64, real int) []byte {
	t.Helper()
	data := bytes.Repeat([]byte{'A'}, real)
	var comp bytes.Buffer
	fw, _ := flate.NewWriter(&comp, flate.BestCompression)
	fw.Write(data)
	fw.Close()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(&zip.FileHeader{Name: ManifestName, Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(data),
		CompressedSize64: uint64(comp.Len()), UncompressedSize64: declared})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(comp.Bytes())
	zw.Close()
	return buf.Bytes()
}

func TestZipBombAndLimits(t *testing.T) {
	// Header lies about the size: reading stops at the declared size and fails.
	b := bomb(t, 10, 50<<20)
	_, err := Inspect(bytes.NewReader(b), int64(len(b)), DefaultLimits)
	check(t, "zip bomb", err, CheckIntegrity)
	// Honest header over the per-file limit is rejected before decompressing.
	lim := DefaultLimits
	lim.FileSize, lim.JSONBytes = 1<<20, 1<<20
	b = bomb(t, 2<<20, 2<<20)
	_, err = Inspect(bytes.NewReader(b), int64(len(b)), lim)
	check(t, "oversized decompressed file", err, CheckLimits)

	f, _ := basicFx(t)
	pkg := f.bytes(nil)
	small := DefaultLimits
	small.Files = 1
	check(t, "excessive file count", validate(pkg, small), CheckLimits)
	small = DefaultLimits
	small.CompressedSize = int64(len(pkg) - 1)
	check(t, "oversized compressed package", validate(pkg, small), CheckLimits)
	small = DefaultLimits
	small.TotalSize = 100
	check(t, "oversized total content", validate(pkg, small), CheckLimits)
	small = DefaultLimits
	small.Resources = 0
	check(t, "excessive resource count", validate(pkg, small), CheckLimits)
}

func schemaKeys(t *testing.T, s map[string]any) (required, props []string) {
	for _, r := range s["required"].([]any) {
		required = append(required, r.(string))
	}
	for k := range s["properties"].(map[string]any) {
		props = append(props, k)
	}
	sort.Strings(required)
	sort.Strings(props)
	if s["additionalProperties"] != false {
		t.Errorf("schema object %v must be closed", props)
	}
	return required, props
}

func sortedCopy(a []string) []string {
	b := append([]string{}, a...)
	sort.Strings(b)
	return b
}

// The hand validators enforce exactly the checked-in RPS §17.2-17.3 schemas.
func TestSchemasMatchValidator(t *testing.T) {
	load := func(name string) map[string]any {
		b, err := os.ReadFile(filepath.Join("..", "..", "schemas", "package", "1.0.0", name))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := canonjson.Decode(b, 0)
		if err != nil {
			t.Fatal(err)
		}
		return raw.(map[string]any)
	}
	man := load("manifest.schema.json")
	props := man["properties"].(map[string]any)
	pkg := props["package"].(map[string]any)
	for _, c := range []struct {
		name   string
		schema map[string]any
		keys   []string
	}{
		{"manifest", man, ManifestKeys},
		{"package", pkg, PackageKeys},
		{"publisher", pkg["properties"].(map[string]any)["publisher"].(map[string]any), PublisherKeys},
		{"resource entry", props["resources"].(map[string]any)["items"].(map[string]any), ResourceEntryKeys},
		{"file entry", props["files"].(map[string]any)["items"].(map[string]any), FileEntryKeys},
		{"signature", load("signature.schema.json"), EnvelopeKeys},
	} {
		req, p := schemaKeys(t, c.schema)
		if want := sortedCopy(c.keys); !reflect.DeepEqual(req, want) || !reflect.DeepEqual(p, want) {
			t.Errorf("%s: schema required %v properties %v != validator %v", c.name, req, p, want)
		}
	}
	roles := props["files"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["role"].(map[string]any)["enum"].([]any)
	var got []string
	for _, r := range roles {
		got = append(got, r.(string))
	}
	if !reflect.DeepEqual(sortedCopy(got), sortedCopy([]string{RoleResource, RoleAttachment, RolePayload})) {
		t.Errorf("role enum %v", got)
	}
}
