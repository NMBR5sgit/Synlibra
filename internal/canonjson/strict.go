// Package canonjson implements strict JSON decoding (API spec §3.3) and
// RFC 8785 JSON Canonicalization Scheme (JCS) serialization.
package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"unicode/utf8"
)

// DefaultMaxDepth is the maximum nesting depth (API spec §3.3).
const DefaultMaxDepth = 64

// Error kinds returned by the strict decoder.
var (
	ErrInvalidUTF8   = errors.New("invalid UTF-8")
	ErrDuplicateKey  = errors.New("duplicate object key")
	ErrTooDeep       = errors.New("maximum nesting depth exceeded")
	ErrNonFinite     = errors.New("non-finite number")
	ErrTrailingData  = errors.New("trailing data after JSON value")
	ErrInvalidSyntax = errors.New("invalid JSON")
)

// DecodeError describes a strict decoding failure.
type DecodeError struct {
	Kind error
	Path string
}

func (e *DecodeError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("%v at %s", e.Kind, e.Path)
	}
	return e.Kind.Error()
}

func (e *DecodeError) Unwrap() error { return e.Kind }

// Decode parses data strictly into a generic tree: map[string]any, []any,
// string, json.Number, bool or nil.
func Decode(data []byte, maxDepth int) (any, error) {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	if !utf8.Valid(data) {
		return nil, &DecodeError{Kind: ErrInvalidUTF8}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, 0, maxDepth, "$")
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, &DecodeError{Kind: ErrTrailingData}
	}
	return v, nil
}

func parseValue(dec *json.Decoder, depth, maxDepth int, path string) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, &DecodeError{Kind: ErrInvalidSyntax, Path: path}
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth+1 > maxDepth {
			return nil, &DecodeError{Kind: ErrTooDeep, Path: path}
		}
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, &DecodeError{Kind: ErrInvalidSyntax, Path: path}
				}
				k, ok := kt.(string)
				if !ok {
					return nil, &DecodeError{Kind: ErrInvalidSyntax, Path: path}
				}
				if _, dup := obj[k]; dup {
					return nil, &DecodeError{Kind: ErrDuplicateKey, Path: path + "." + k}
				}
				v, err := parseValue(dec, depth+1, maxDepth, path+"."+k)
				if err != nil {
					return nil, err
				}
				obj[k] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, &DecodeError{Kind: ErrInvalidSyntax, Path: path}
			}
			return obj, nil
		case '[':
			arr := []any{}
			i := 0
			for dec.More() {
				v, err := parseValue(dec, depth+1, maxDepth, path+"["+strconv.Itoa(i)+"]")
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
				i++
			}
			if _, err := dec.Token(); err != nil {
				return nil, &DecodeError{Kind: ErrInvalidSyntax, Path: path}
			}
			return arr, nil
		default:
			return nil, &DecodeError{Kind: ErrInvalidSyntax, Path: path}
		}
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, &DecodeError{Kind: ErrNonFinite, Path: path}
		}
		return t, nil
	default:
		return t, nil // string, bool, nil
	}
}

// Validate checks data against the strict rules without returning the tree.
func Validate(data []byte, maxDepth int) error {
	_, err := Decode(data, maxDepth)
	return err
}

// Unmarshal validates data strictly, then decodes into v rejecting unknown
// fields. Use for security-sensitive typed parameters.
func Unmarshal(data []byte, v any) error {
	if err := Validate(data, DefaultMaxDepth); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	return nil
}
