package packages

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/rules"
	"github.com/NMBR5sgit/Synlibra/internal/semver"
)

// Package format identity (RPS §10).
const (
	FormatName    = "synlibra.package"
	FormatVersion = "1.0.0"
)

// File roles (RPS §10.2).
const (
	RoleResource   = "resource"
	RoleAttachment = "attachment"
	RolePayload    = "payload"
)

var (
	uuidRe         = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	shaRe          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	resourcePathRe = regexp.MustCompile(`^resources/([0-9a-f-]{36})/resource\.json$`)
)

// Closed property sets of the manifest schema (RPS §17.2); every key is
// required. TestSchemasMatchValidator keeps them equal to the schema.
var (
	ManifestKeys      = []string{"format", "format_version", "package", "resources", "files", "manifest_digest"}
	PackageKeys       = []string{"id", "name", "version", "created_at", "publisher", "minimum_core_version", "required_features"}
	PublisherKeys     = []string{"id", "name"}
	ResourceEntryKeys = []string{"resource_id", "revision_id", "path", "sha256"}
	FileEntryKeys     = []string{"path", "sha256", "size", "role"}
)

// Publisher is package publisher metadata.
type Publisher struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// PackageInfo is the manifest "package" object.
type PackageInfo struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Version            string    `json:"version"`
	CreatedAt          string    `json:"created_at"`
	Publisher          Publisher `json:"publisher"`
	MinimumCoreVersion string    `json:"minimum_core_version"`
	RequiredFeatures   []string  `json:"required_features"`
}

// ResourceEntry is a resource inventory entry.
type ResourceEntry struct {
	ResourceID string `json:"resource_id"`
	RevisionID string `json:"revision_id"`
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
}

// FileEntry is a file inventory entry.
type FileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Role   string `json:"role"`
}

// Manifest is a validated package manifest.
type Manifest struct {
	Format         string          `json:"format"`
	FormatVersion  string          `json:"format_version"`
	Package        PackageInfo     `json:"package"`
	Resources      []ResourceEntry `json:"resources"`
	Files          []FileEntry     `json:"files"`
	ManifestDigest string          `json:"manifest_digest"`
}

// Digest computes the manifest digest (RPS §10.3): SHA-256 over the RFC 8785
// form of the manifest without manifest_digest.
func Digest(tree map[string]any) (string, error) {
	cp := make(map[string]any, len(tree))
	for k, v := range tree {
		if k != "manifest_digest" {
			cp[k] = v
		}
	}
	c, err := canonjson.Marshal(cp)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(c)
	return hex.EncodeToString(s[:]), nil
}

// closed checks an object has exactly the allowed keys and all required
// ones (the §17.2 schema is closed at every level).
func closed(x any, path string, required, optional []string) (map[string]any, error) {
	m, ok := x.(map[string]any)
	if !ok {
		return nil, invalid(CheckManifest, path, path+" must be an object")
	}
	allowed := map[string]bool{}
	for _, k := range append(append([]string{}, required...), optional...) {
		allowed[k] = true
	}
	var unknown []string
	for k := range m {
		if !allowed[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, invalid(CheckManifest, path, path+" has unknown properties: "+strings.Join(unknown, ", "))
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, invalid(CheckManifest, path+"."+k, path+"."+k+" is required")
		}
	}
	return m, nil
}

func str(m map[string]any, k, path string, min, max int) (string, error) {
	s, ok := m[k].(string)
	n := len([]rune(s))
	if !ok || n < min || (max > 0 && n > max) {
		return "", invalid(CheckManifest, path+"."+k, fmt.Sprintf("%s.%s must be a string of %d to %d characters", path, k, min, max))
	}
	return s, nil
}

func match(m map[string]any, k, path string, re *regexp.Regexp) (string, error) {
	s, ok := m[k].(string)
	if !ok || !re.MatchString(s) {
		return "", invalid(CheckManifest, path+"."+k, path+"."+k+" has an invalid format")
	}
	return s, nil
}

// ParseManifest validates manifest bytes structurally (RPS §17.2) and
// semantically (identifiers, versions, compatibility, digest, inventory
// uniqueness). supports reports the features this Core supports.
func ParseManifest(b []byte, lim Limits, supports func(string) bool) (*Manifest, map[string]any, error) {
	raw, err := canonjson.Decode(b, lim.JSONDepth)
	if err != nil {
		return nil, nil, invalid(CheckManifest, ManifestName, "manifest is not strict JSON: "+err.Error())
	}
	top, ok := raw.(map[string]any)
	if !ok {
		return nil, nil, invalid(CheckManifest, "$", "manifest must be an object")
	}
	// Format checks first, so unsupported versions are reported as such.
	if top["format"] != FormatName {
		return nil, nil, invalid(CheckManifest, "$.format", "format must be "+FormatName)
	}
	if top["format_version"] != FormatVersion {
		return nil, nil, invalid(CheckManifest, "$.format_version", "unsupported package format version (supported: "+FormatVersion+")")
	}
	if top, err = closed(top, "$", ManifestKeys, nil); err != nil {
		return nil, nil, err
	}
	m := &Manifest{Format: FormatName, FormatVersion: FormatVersion}
	pk, err := closed(top["package"], "$.package", PackageKeys, nil)
	if err != nil {
		return nil, nil, err
	}
	const pp = "$.package"
	if m.Package.ID, err = match(pk, "id", pp, uuidRe); err != nil {
		return nil, nil, err
	}
	if m.Package.Name, err = str(pk, "name", pp, 1, 256); err != nil {
		return nil, nil, err
	}
	if m.Package.Version, err = str(pk, "version", pp, 1, 128); err != nil || !semver.Valid(m.Package.Version) {
		return nil, nil, invalid(CheckManifest, pp+".version", "package version must be a Semantic Versioning 2.0.0 version")
	}
	if m.Package.CreatedAt, err = str(pk, "created_at", pp, 1, 64); err != nil {
		return nil, nil, err
	}
	if _, err := clock.ParseStrict(m.Package.CreatedAt); err != nil {
		return nil, nil, invalid(CheckManifest, pp+".created_at", "created_at must be a UTC RFC 3339 timestamp")
	}
	pub, err := closed(pk["publisher"], pp+".publisher", PublisherKeys, nil)
	if err != nil {
		return nil, nil, err
	}
	if m.Package.Publisher.ID, err = str(pub, "id", pp+".publisher", 1, 128); err != nil {
		return nil, nil, err
	}
	if m.Package.Publisher.Name, err = str(pub, "name", pp+".publisher", 1, 256); err != nil {
		return nil, nil, err
	}
	if m.Package.MinimumCoreVersion, err = str(pk, "minimum_core_version", pp, 1, 64); err != nil || !semver.Valid(m.Package.MinimumCoreVersion) {
		return nil, nil, invalid(CheckManifest, pp+".minimum_core_version", "minimum_core_version must be a Semantic Versioning 2.0.0 version")
	}
	if n, _ := semver.CompareStrings(m.Package.MinimumCoreVersion, resources.CompatibilityLevel); n > 0 {
		return nil, nil, invalid(CheckManifest, pp+".minimum_core_version", "the package requires a newer Core (supported: "+resources.CompatibilityLevel+")")
	}
	rf, ok := pk["required_features"].([]any)
	if !ok {
		return nil, nil, invalid(CheckManifest, pp+".required_features", "required_features must be an array")
	}
	m.Package.RequiredFeatures = []string{}
	seenF := map[string]bool{}
	for i, x := range rf {
		s, ok := x.(string)
		p := fmt.Sprintf("%s.required_features[%d]", pp, i)
		if !ok || s == "" || len(s) > 128 || seenF[s] {
			return nil, nil, invalid(CheckManifest, p, "required features must be unique non-empty strings of at most 128 characters")
		}
		if !supports(s) {
			return nil, nil, invalid(CheckManifest, p, "unknown mandatory feature "+s)
		}
		seenF[s] = true
		m.Package.RequiredFeatures = append(m.Package.RequiredFeatures, s)
	}
	if m.ManifestDigest, err = match(top, "manifest_digest", "$", shaRe); err != nil {
		return nil, nil, err
	}
	rs, ok := top["resources"].([]any)
	if !ok || len(rs) == 0 {
		return nil, nil, invalid(CheckManifest, "$.resources", "resources must be a non-empty array")
	}
	if len(rs) > lim.Resources {
		return nil, nil, invalid(CheckLimits, "$.resources", fmt.Sprintf("package has more than %d resources", lim.Resources))
	}
	seenR := map[string]bool{}
	for i, x := range rs {
		p := fmt.Sprintf("$.resources[%d]", i)
		e, err := closed(x, p, ResourceEntryKeys, nil)
		if err != nil {
			return nil, nil, err
		}
		var r ResourceEntry
		if r.ResourceID, err = match(e, "resource_id", p, uuidRe); err != nil {
			return nil, nil, err
		}
		if r.RevisionID, err = match(e, "revision_id", p, uuidRe); err != nil {
			return nil, nil, err
		}
		if r.Path, err = match(e, "path", p, resourcePathRe); err != nil {
			return nil, nil, err
		}
		if r.SHA256, err = match(e, "sha256", p, shaRe); err != nil {
			return nil, nil, err
		}
		if resourcePathRe.FindStringSubmatch(r.Path)[1] != r.ResourceID {
			return nil, nil, invalid(CheckInventoryRule, p+".path", "resource path does not name the resource ID")
		}
		if seenR[r.ResourceID] {
			return nil, nil, invalid(CheckInventoryRule, p+".resource_id", "duplicate resource in the inventory")
		}
		seenR[r.ResourceID] = true
		m.Resources = append(m.Resources, r)
	}
	fs, ok := top["files"].([]any)
	if !ok {
		return nil, nil, invalid(CheckManifest, "$.files", "files must be an array")
	}
	if len(fs) > lim.Files {
		return nil, nil, invalid(CheckLimits, "$.files", fmt.Sprintf("package has more than %d files", lim.Files))
	}
	seenP, folded := map[string]bool{}, map[string]bool{}
	for i, x := range fs {
		p := fmt.Sprintf("$.files[%d]", i)
		e, err := closed(x, p, FileEntryKeys, nil)
		if err != nil {
			return nil, nil, err
		}
		var f FileEntry
		if f.Path, err = str(e, "path", p, 1, lim.PathBytes); err != nil {
			return nil, nil, err
		}
		if err := CheckPath(f.Path, lim); err != nil || strings.HasSuffix(f.Path, "/") {
			return nil, nil, invalid(CheckPathRule, safePath(f.Path), "invalid inventory path")
		}
		if f.Path == ManifestName || f.Path == SignatureName {
			return nil, nil, invalid(CheckInventoryRule, f.Path, "the manifest and signature are not part of the file inventory")
		}
		if f.SHA256, err = match(e, "sha256", p, shaRe); err != nil {
			return nil, nil, err
		}
		n, ok := e["size"].(json.Number)
		size, convErr := n.Int64()
		if !ok || convErr != nil || size < 0 || strings.ContainsAny(string(n), ".eE") {
			return nil, nil, invalid(CheckManifest, p+".size", "size must be a non-negative integer")
		}
		f.Size = size
		role, _ := e["role"].(string)
		if role != RoleResource && role != RoleAttachment && role != RolePayload {
			return nil, nil, invalid(CheckManifest, p+".role", "unknown file role")
		}
		f.Role = role
		if seenP[f.Path] {
			return nil, nil, invalid(CheckInventoryRule, f.Path, "duplicate path in the file inventory")
		}
		if folded[rules.Fold(f.Path)] {
			return nil, nil, invalid(CheckInventoryRule, f.Path, "inventory paths collide on case-insensitive file systems")
		}
		seenP[f.Path], folded[rules.Fold(f.Path)] = true, true
		m.Files = append(m.Files, f)
	}
	d, err := Digest(top)
	if err != nil {
		return nil, nil, invalid(CheckManifest, "$", "manifest cannot be canonicalized")
	}
	if d != m.ManifestDigest {
		return nil, nil, invalid(CheckDigest, "$.manifest_digest", "manifest digest does not match the manifest")
	}
	return m, top, nil
}

// CheckInventory enforces RPS §10.2 against the archive: every declared file
// exists with the declared digest and size, nothing undeclared exists, and
// the resource inventory corresponds exactly to the resource files.
func CheckInventory(a *Archive, m *Manifest) (map[string]FileEntry, error) {
	byPath := make(map[string]FileEntry, len(m.Files))
	for _, f := range m.Files {
		byPath[f.Path] = f
	}
	for _, p := range a.Paths() {
		if _, ok := byPath[p]; !ok {
			return nil, invalid(CheckInventoryRule, p, "undeclared file in the archive")
		}
	}
	for _, f := range m.Files {
		sha, n, err := a.Digest(f.Path)
		if err != nil {
			return nil, err
		}
		if n != f.Size {
			return nil, invalid(CheckIntegrity, f.Path, "file size does not match the inventory")
		}
		if sha != f.SHA256 {
			return nil, invalid(CheckIntegrity, f.Path, "file digest does not match the inventory")
		}
		if f.Role == RoleAttachment {
			if want := "blobs/sha256/" + f.SHA256[:2] + "/" + f.SHA256[2:4] + "/" + f.SHA256; f.Path != want {
				return nil, invalid(CheckInventoryRule, f.Path, "attachment files must be stored at their content address")
			}
		}
		if f.Role == RoleResource && !resourcePathRe.MatchString(f.Path) {
			return nil, invalid(CheckInventoryRule, f.Path, "resource files must be resources/<id>/resource.json")
		}
		if f.Role != RoleResource && resourcePathRe.MatchString(f.Path) {
			return nil, invalid(CheckInventoryRule, f.Path, "resource documents must have the resource role")
		}
	}
	inv := map[string]bool{}
	for _, r := range m.Resources {
		f, ok := byPath[r.Path]
		if !ok || f.Role != RoleResource {
			return nil, invalid(CheckInventoryRule, r.Path, "resource inventory entry does not reference a declared resource file")
		}
		if f.SHA256 != r.SHA256 {
			return nil, invalid(CheckInventoryRule, r.Path, "resource inventory digest differs from the file inventory")
		}
		inv[r.Path] = true
	}
	for _, f := range m.Files {
		if f.Role == RoleResource && !inv[f.Path] {
			return nil, invalid(CheckInventoryRule, f.Path, "resource file is missing from the resource inventory")
		}
	}
	return byPath, nil
}
