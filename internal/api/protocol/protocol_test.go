package protocol

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
)

func sorted(a []string) []string { b := append([]string(nil), a...); sort.Strings(b); return b }

// The envelope schema and the hand-written decoder must agree on fields.
func TestEnvelopeSchemaMatchesDecoder(t *testing.T) {
	b, err := os.ReadFile("../../../schemas/api/1.0/envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := canonjson.Decode(b, canonjson.DefaultMaxDepth)
	if err != nil {
		t.Fatal(err)
	}
	req := v.(map[string]any)["$defs"].(map[string]any)["request"].(map[string]any)
	var props, req2 []string
	for k := range req["properties"].(map[string]any) {
		props = append(props, k)
	}
	for _, k := range req["required"].([]any) {
		req2 = append(req2, k.(string))
	}
	var dec []string
	for k := range requestFields {
		dec = append(dec, k)
	}
	if !reflect.DeepEqual(sorted(props), sorted(dec)) || !reflect.DeepEqual(sorted(req2), sorted(requiredRequestFields)) {
		t.Fatalf("schema %v/%v decoder %v/%v", props, req2, dec, requiredRequestFields)
	}
	// Response struct tags match the response schema.
	resp := v.(map[string]any)["$defs"].(map[string]any)["response"].(map[string]any)
	var rp []string
	for k := range resp["properties"].(map[string]any) {
		rp = append(rp, k)
	}
	var tags []string
	rt := reflect.TypeOf(Response{})
	for i := 0; i < rt.NumField(); i++ {
		tags = append(tags, strings.Split(rt.Field(i).Tag.Get("json"), ",")[0])
	}
	if !reflect.DeepEqual(sorted(rp), sorted(tags)) {
		t.Fatalf("response schema %v struct %v", rp, tags)
	}
}

func TestNewRequestDecodesBack(t *testing.T) {
	key := "idem-key-0123456789"
	r, err := NewRequest("system.health", nil, &key, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	got, rid, err := DecodeRequest(b)
	if err != nil || rid == nil || *rid != r.RequestID || got.Method != "system.health" || *got.IdempotencyKey != key || string(got.Params) != "{}" {
		t.Fatalf("%+v %v %v", got, rid, err)
	}
}

func TestErrorFromNeverLeaks(t *testing.T) {
	// Non-errs error: generic internal, cause hidden.
	e := ErrorFrom(errors.New("open C:\\Users\\secret\\db: denied"))
	if e.Code != string(errs.SystemInternal) || strings.Contains(e.Message, "secret") || e.Details == nil {
		t.Fatalf("%+v", e)
	}
	// Wrapped cause is never serialized.
	e = ErrorFrom(errs.Wrap(errs.DBIOFailure, "Storage failed.", errors.New("secret path")))
	b, _ := json.Marshal(e)
	if strings.Contains(string(b), "secret") || e.Code != string(errs.DBIOFailure) {
		t.Fatalf("%s", b)
	}
	// Unregistered code is downgraded to internal.
	if e := ErrorFrom(errs.New("CORE.MADE.UP", "x")); e.Code != string(errs.SystemInternal) {
		t.Fatalf("%+v", e)
	}
}

func TestFailureAndAsErrorRoundTrip(t *testing.T) {
	rid := "019b7d50-2a11-7b91-9b6a-1c6d4d5f8a20"
	f := Failure(&rid, errs.New(errs.APIBusy, "").WithDetails(map[string]any{"k": "v"}))
	b, _ := json.Marshal(f)
	r, err := DecodeResponse(b)
	if err != nil {
		t.Fatal(err)
	}
	ae := errs.As(r.AsError())
	if ae.Code != errs.APIBusy || ae.Details["k"] != "v" || ae.Retryable != errs.Lookup(errs.APIBusy).Retryable {
		t.Fatalf("%+v", ae)
	}
	if string(r.Data) != "null" || *r.RequestID != rid {
		t.Fatalf("%s", b)
	}
	// Strict client decoding.
	if _, err := DecodeResponse([]byte(`{"protocol":"synlibra.core","status":"weird"}`)); err == nil {
		t.Fatal("bad status accepted")
	}
	if _, err := DecodeResponse([]byte(`{"protocol":"synlibra.core","protocol":"x"}`)); err == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestDecodeParamsReasons(t *testing.T) {
	var p struct {
		A string `json:"a"`
	}
	for raw, reason := range map[string]string{`{"b":1}`: "unknown_field", `{"a":1}`: "wrong_type", `{"a":"x","a":"y"}`: "duplicate_key"} {
		err := DecodeParams(json.RawMessage(raw), &p)
		if e := errs.As(err); e == nil || e.Code != errs.APIInvalidRequest || e.Details["reason"] != reason {
			t.Errorf("%s: %v", raw, err)
		}
	}
	if err := DecodeParams(json.RawMessage(`{"a":"ok"}`), &p); err != nil || p.A != "ok" {
		t.Fatal(err)
	}
}
