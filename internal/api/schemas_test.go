package api

import (
	"bytes"
	"encoding/json"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
	"github.com/NMBR5sgit/Synlibra/internal/resources"
	"github.com/NMBR5sgit/Synlibra/internal/transfers"
)

var update = flag.Bool("update", false, "regenerate generated schema files")

const schemaRoot = "../../schemas"

func loadSchema(t *testing.T, rel string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(schemaRoot, rel))
	if err != nil {
		t.Fatal(err)
	}
	v, err := canonjson.Decode(b, canonjson.DefaultMaxDepth)
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return v.(map[string]any)
}

// Every schema file is strict JSON (no duplicate keys etc.) with $schema/$id.
func TestSchemasWellFormed(t *testing.T) {
	n := 0
	err := filepath.WalkDir(schemaRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		rel, _ := filepath.Rel(schemaRoot, p)
		s := loadSchema(t, rel)
		if s["$schema"] == nil || s["$id"] == nil {
			t.Errorf("%s: missing $schema/$id", rel)
		}
		n++
		return nil
	})
	if err != nil || n == 0 {
		t.Fatalf("walk: %v (%d files)", err, n)
	}
}

func jsonFields(typ reflect.Type) []string {
	var out []string
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if tag != "" && tag != "-" {
			out = append(out, tag)
		}
	}
	sort.Strings(out)
	return out
}

func keys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func strs(a any) []string {
	var out []string
	for _, v := range a.([]any) {
		out = append(out, v.(string))
	}
	sort.Strings(out)
	return out
}

// Method result structs and params structs must match their schemas exactly.
func TestMethodSchemasMatchImplementation(t *testing.T) {
	cases := []struct {
		file        string
		result      any
		params      any
		allRequired bool
	}{
		{"api/1.0/methods/system.hello.json", HelloResult{}, helloParams{}, true},
		{"api/1.0/methods/system.health.json", HealthResult{}, emptyParams{}, true},
		{"api/1.0/methods/system.capabilities.json", CapabilitiesResult{}, emptyParams{}, true},
		{"api/1.0/methods/permission.check.json", PermissionCheckResult{}, permissionCheckParams{}, true},
		{"api/1.0/methods/resource.create.json", resources.MutationResult{}, resourceCreateParams{}, true},
		{"api/1.0/methods/resource.update.json", resources.MutationResult{}, resourceUpdateParams{}, true},
		{"api/1.0/methods/resource.set_state.json", resources.MutationResult{}, resourceSetStateParams{}, true},
		{"api/1.0/methods/resource.trust_change.json", resources.MutationResult{}, resourceTrustChangeParams{}, true},
		{"api/1.0/methods/resource.get.json", resources.GetResult{}, resourceGetParams{}, true},
		{"api/1.0/methods/resource.get_revision.json", resources.RevisionResult{}, resourceGetRevisionParams{}, true},
		{"api/1.0/methods/resource.list.json", resources.ListResult{}, resourceListParams{}, true},
		{"api/1.0/methods/resource.resolve_dependencies.json", resources.ResolveResult{}, resourceResolveParams{}, true},
		{"api/1.0/methods/content.begin_transfer.json", transfers.BeginResult{}, beginTransferParams{}, true},
		{"api/1.0/methods/content.transfer_chunk.json", transfers.ChunkResult{}, chunkParams{}, true},
		{"api/1.0/methods/content.finish_transfer.json", transfers.FinishResult{}, transferIDParams{}, true},
		{"api/1.0/methods/content.cancel_transfer.json", transfers.FinishResult{}, transferIDParams{}, true},
		{"api/1.0/methods/package.validate.json", packages.Report{}, packageValidateParams{}, true},
		{"api/1.0/methods/package.import.json", packages.ImportResult{}, packageImportParams{}, true},
		{"api/1.0/methods/package.export.json", packages.ExportResult{}, packageExportParams{}, true},
		{"api/1.0/methods/resource.retrieve.json", RetrieveResult{}, retrieveParams{}, true},
		{"api/1.0/methods/resource.evaluate_rules.json", EvaluateRulesResult{}, evaluateParams{}, true},
		{"api/1.0/methods/acknowledgment.get_status.json", AckStatusResult{}, emptyAckParams{}, true},
		{"api/1.0/methods/acknowledgment.submit.json", AckSubmitResult{}, ackSubmitParams{}, true},
		{"api/1.0/methods/policy.get_status.json", PolicyStatusResult{}, emptyAckParams{}, true},
		{"api/1.0/methods/policy.get_requirements.json", PolicyRequirementsResult{}, emptyAckParams{}, true},
		{"api/1.0/methods/changes.get_since.json", ChangesResult{}, changesParams{}, true},
		{"api/1.0/methods/audit.get_events.json", AuditResult{}, auditParams{}, true},
		{"api/1.0/methods/maintenance.health_check.json", HealthCheckResult{}, healthCheckParams{}, true}}
	for _, c := range cases {
		defs := loadSchema(t, c.file)["$defs"].(map[string]any)
		res := defs["result"].(map[string]any)
		want := jsonFields(reflect.TypeOf(c.result))
		if got := keys(res["properties"].(map[string]any)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s result properties %v != struct %v", c.file, got, want)
		}
		if got := strs(res["required"]); c.allRequired && !reflect.DeepEqual(got, want) {
			t.Errorf("%s result required %v != struct %v", c.file, got, want)
		}
		par := defs["params"].(map[string]any)
		if par["additionalProperties"] != false {
			t.Errorf("%s params must be closed", c.file)
		}
		props, _ := par["properties"].(map[string]any)
		if got, want := keys(props), jsonFields(reflect.TypeOf(c.params)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s params %v != struct %v", c.file, got, want)
		}
	}
	// The permission enum is exactly the authorization registry.
	perm := loadSchema(t, "api/1.0/methods/permission.check.json")["$defs"].(map[string]any)["permission"].(map[string]any)
	if got := strs(perm["enum"]); !reflect.DeepEqual(got, authorization.Names()) {
		t.Errorf("permission enum %v != registry %v", got, authorization.Names())
	}
	// Every registered method has a schema file.
	srv := NewServer(Deps{})
	for _, m := range srv.Methods() {
		if _, err := os.Stat(filepath.Join(schemaRoot, "api/1.0/methods", m+".json")); err != nil {
			t.Errorf("method %s has no schema", m)
		}
	}
}

// errors.json is generated from the registry; -update regenerates it.
func TestErrorsSchemaMatchesRegistry(t *testing.T) {
	var codes []string
	entries := []map[string]any{}
	for _, d := range errs.All() {
		codes = append(codes, string(d.Code))
		entries = append(entries, map[string]any{"code": string(d.Code), "meaning": d.Meaning, "retryable": d.Retryable, "conditional": d.Conditional})
	}
	doc := map[string]any{
		"$schema":     "https://json-schema.org/draft/2020-12/schema",
		"$id":         "https://schemas.synlibra.invalid/api/1.0/errors.json",
		"title":       "Registered Core error codes",
		"description": "GENERATED from internal/errs/registry.go by `go test ./internal/api -run TestErrorsSchemaMatchesRegistry -update`. Do not edit.",
		"type":        "string",
		"enum":        codes,
		"x-registry":  entries,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	p := filepath.Join(schemaRoot, "api/1.0/errors.json")
	if *update {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cur, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(cur, []byte("\r\n"), []byte("\n")), b) {
		t.Fatal("schemas/api/1.0/errors.json is stale; run: go test ./internal/api -run TestErrorsSchemaMatchesRegistry -update")
	}
}
