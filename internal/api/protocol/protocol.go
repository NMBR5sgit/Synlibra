// Package protocol defines the SCP 1.0 wire envelope (Core API spec §3-4):
// request/response structures, strict decoding and error objects. It is
// shared by the Core server and by agent clients (agentkit), and has no
// dependency on Core internals.
package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
)

// Protocol constants.
const (
	Name    = "synlibra.core"
	Version = "1.0"
)

// SupportedVersions lists protocol versions this build speaks, newest first.
var SupportedVersions = []string{"1.0"}

// Request is the request envelope (§3.1).
type Request struct {
	Protocol        string          `json:"protocol"`
	ProtocolVersion string          `json:"protocol_version"`
	RequestID       string          `json:"request_id"`
	Method          string          `json:"method"`
	AgentInstanceID *string         `json:"agent_instance_id"`
	IdempotencyKey  *string         `json:"idempotency_key"`
	Params          json.RawMessage `json:"params"`
}

// ErrorObject is the response error (§3.2).
type ErrorObject struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	Retryable bool           `json:"retryable"`
	Details   map[string]any `json:"details"`
}

// Response is the response envelope (§3.2). RequestID is null when the
// request could not be parsed far enough to identify it.
type Response struct {
	Protocol        string          `json:"protocol"`
	ProtocolVersion string          `json:"protocol_version"`
	RequestID       *string         `json:"request_id"`
	Status          string          `json:"status"`
	Data            json.RawMessage `json:"data"`
	Error           *ErrorObject    `json:"error"`
}

var (
	methodRE  = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
)

var requestFields = map[string]bool{
	"protocol": true, "protocol_version": true, "request_id": true, "method": true,
	"agent_instance_id": true, "idempotency_key": true, "params": true,
}

var requiredRequestFields = []string{"protocol", "protocol_version", "request_id", "method", "params"}

func invalid(reason, field string) *errs.E {
	d := map[string]any{"reason": reason}
	if field != "" {
		d["field"] = field
	}
	return errs.New(errs.APIInvalidRequest, "The request envelope is invalid.").WithDetails(d)
}

// DecodeRequest strictly parses and validates a request envelope. On error it
// still returns the request ID when one could be identified, so the response
// can echo it.
func DecodeRequest(b []byte) (*Request, *string, error) {
	if err := canonjson.Validate(b, canonjson.DefaultMaxDepth); err != nil {
		return nil, nil, invalid(jsonReason(err), "")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, nil, invalid("not_an_object", "")
	}
	var rid *string
	if v, ok := raw["request_id"]; ok {
		var s string
		if json.Unmarshal(v, &s) == nil && ids.IsUUID(s) {
			rid = &s
		}
	}
	for k := range raw {
		if !requestFields[k] {
			return nil, rid, invalid("unknown_field", k)
		}
	}
	for _, k := range requiredRequestFields {
		if v, ok := raw[k]; !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, rid, invalid("missing_field", k)
		}
	}
	var r Request
	str := func(k string, dst *string) error {
		if err := json.Unmarshal(raw[k], dst); err != nil {
			return invalid("wrong_type", k)
		}
		return nil
	}
	optStr := func(k string, dst **string) error {
		v, ok := raw[k]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return invalid("wrong_type", k)
		}
		*dst = &s
		return nil
	}
	for k, dst := range map[string]*string{"protocol": &r.Protocol, "protocol_version": &r.ProtocolVersion, "request_id": &r.RequestID, "method": &r.Method} {
		if err := str(k, dst); err != nil {
			return nil, rid, err
		}
	}
	if err := optStr("agent_instance_id", &r.AgentInstanceID); err != nil {
		return nil, rid, err
	}
	if err := optStr("idempotency_key", &r.IdempotencyKey); err != nil {
		return nil, rid, err
	}
	if r.Protocol != Name {
		return nil, rid, invalid("wrong_protocol", "protocol")
	}
	if !versionRE.MatchString(r.ProtocolVersion) {
		return nil, rid, invalid("invalid_value", "protocol_version")
	}
	if !ids.IsV7(r.RequestID) {
		return nil, rid, invalid("request_id_not_uuidv7", "request_id")
	}
	if len(r.Method) > 128 || !methodRE.MatchString(r.Method) {
		return nil, rid, invalid("invalid_value", "method")
	}
	if r.AgentInstanceID != nil && !ids.IsUUID(*r.AgentInstanceID) {
		return nil, rid, invalid("invalid_value", "agent_instance_id")
	}
	if k := r.IdempotencyKey; k != nil && (len(*k) < 16 || len(*k) > 128 || strings.TrimSpace(*k) != *k) {
		return nil, rid, invalid("invalid_value", "idempotency_key")
	}
	p := bytes.TrimSpace(raw["params"])
	if len(p) == 0 || p[0] != '{' {
		return nil, rid, invalid("params_not_object", "params")
	}
	r.Params = p
	return &r, rid, nil
}

func jsonReason(err error) string {
	var de *canonjson.DecodeError
	if errors.As(err, &de) {
		switch {
		case errors.Is(de.Kind, canonjson.ErrDuplicateKey):
			return "duplicate_key"
		case errors.Is(de.Kind, canonjson.ErrTooDeep):
			return "too_deep"
		case errors.Is(de.Kind, canonjson.ErrInvalidUTF8):
			return "invalid_utf8"
		case errors.Is(de.Kind, canonjson.ErrNonFinite):
			return "non_finite_number"
		case errors.Is(de.Kind, canonjson.ErrTrailingData):
			return "trailing_data"
		}
	}
	return "invalid_json"
}

// DecodeParams strictly decodes method params into v: duplicate keys,
// unknown fields and type mismatches are CORE.API.INVALID_REQUEST.
func DecodeParams(raw json.RawMessage, v any) error {
	if err := canonjson.Unmarshal(raw, v); err != nil {
		d := map[string]any{"reason": "invalid_params"}
		var de *canonjson.DecodeError
		var ute *json.UnmarshalTypeError
		switch {
		case errors.As(err, &de):
			d["reason"] = jsonReason(err)
		case errors.As(err, &ute):
			d["reason"], d["field"] = "wrong_type", ute.Field
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			d["reason"], d["field"] = "unknown_field", strings.Trim(strings.TrimPrefix(err.Error(), "json: unknown field "), `"`)
		}
		return errs.New(errs.APIInvalidRequest, "The request parameters are invalid.").WithDetails(d)
	}
	return nil
}

// NewRequest builds a request envelope with a fresh UUIDv7 request ID.
func NewRequest(method string, agentInstanceID *string, idempotencyKey *string, params any) (*Request, error) {
	if params == nil {
		params = map[string]any{}
	}
	p, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	return &Request{Protocol: Name, ProtocolVersion: Version, RequestID: ids.New(), Method: method,
		AgentInstanceID: agentInstanceID, IdempotencyKey: idempotencyKey, Params: p}, nil
}

// ErrorFrom converts any error to a safe wire error object. Unregistered or
// non-errs errors become CORE.SYSTEM.INTERNAL with a generic message.
func ErrorFrom(err error) *ErrorObject {
	e := errs.As(err)
	if e == nil || !errs.Registered(e.Code) {
		def := errs.Lookup(errs.SystemInternal)
		return &ErrorObject{Code: string(errs.SystemInternal), Message: def.Meaning, Retryable: false, Details: map[string]any{}}
	}
	msg := e.Message
	if msg == "" {
		msg = errs.Lookup(e.Code).Meaning
	}
	d := e.Details
	if d == nil {
		d = map[string]any{}
	}
	return &ErrorObject{Code: string(e.Code), Message: msg, Retryable: e.Retryable, Details: d}
}

// Success builds a success response.
func Success(requestID string, data any) (*Response, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	rid := requestID
	return &Response{Protocol: Name, ProtocolVersion: Version, RequestID: &rid, Status: "success", Data: b}, nil
}

// Failure builds an error response; requestID may be nil.
func Failure(requestID *string, err error) *Response {
	return &Response{Protocol: Name, ProtocolVersion: Version, RequestID: requestID, Status: "error",
		Data: json.RawMessage("null"), Error: ErrorFrom(err)}
}

// AsError converts an error response back into an *errs.E (client side).
func (r *Response) AsError() error {
	if r.Status == "success" {
		return nil
	}
	if r.Error == nil {
		return errs.New(errs.SystemInternal, "malformed error response")
	}
	e := errs.New(errs.Code(r.Error.Code), r.Error.Message).WithDetails(r.Error.Details).WithRetryable(r.Error.Retryable)
	return e
}

// DecodeResponse parses a response envelope (client side, strict).
func DecodeResponse(b []byte) (*Response, error) {
	var r Response
	if err := canonjson.Unmarshal(b, &r); err != nil {
		return nil, errs.Wrap(errs.APIInvalidRequest, "malformed response", err)
	}
	if r.Protocol != Name || (r.Status != "success" && r.Status != "error") {
		return nil, errs.New(errs.APIInvalidRequest, "malformed response")
	}
	return &r, nil
}
