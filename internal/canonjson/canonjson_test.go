package canonjson

import (
	"errors"
	"strings"
	"testing"
)

func TestRFC8785Example(t *testing.T) {
	bs := string(rune(92))
	in := `{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"` + "€$" + bs + "u000F" + bs + "u000aA'" + bs + "u0042" + bs + "u0022" + bs + "u005c" + bs + bs + bs + `"` + bs + "/" + `","literals":[null,true,false]}`
	want := `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$` + bs + "u000f" + bs + "nA'B" + bs + `"` + bs + bs + bs + bs + bs + `"` + "/" + `"}`
	got, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestNumberFormatting(t *testing.T) {
	cases := map[float64]string{
		0: "0", 1: "1", -1: "-1", 1e20: "100000000000000000000", 1e21: "1e+21",
		5e-324: "5e-324", 1.7976931348623157e308: "1.7976931348623157e+308",
		0.000001: "0.000001", 0.0000001: "1e-7", 123.456: "123.456", -0.5: "-0.5",
		9007199254740991: "9007199254740991",
	}
	for f, want := range cases {
		got, err := FormatNumber(f)
		if err != nil || got != want {
			t.Errorf("FormatNumber(%v) = %q, %v; want %q", f, got, err, want)
		}
	}
}

func TestKeySortingUTF16(t *testing.T) {
	// RFC 8785 §3.2.3 sort example (subset): code-unit order puts U+1F600 (surrogates D83D)
	// before U+FB33 is false; D83D < FB33 so emoji first.
	in := `{"דּ":1,"😀":2,"a":3,"\u0080":4}`
	got, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"a\":3,\"\u0080\":4,\"😀\":2,\"דּ\":1}"
	if string(got) != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestStrictRejections(t *testing.T) {
	cases := []struct {
		name string
		in   string
		kind error
	}{
		{"dup", `{"a":1,"a":2}`, ErrDuplicateKey},
		{"nested dup", `{"x":{"a":1,"a":2}}`, ErrDuplicateKey},
		{"trailing", `{"a":1} {}`, ErrTrailingData},
		{"syntax", `{"a":}`, ErrInvalidSyntax},
		{"overflow number", `{"a":1e400}`, ErrNonFinite},
		{"bad utf8", "{\"a\":\"\xff\"}", ErrInvalidUTF8},
		{"empty", ``, ErrInvalidSyntax},
	}
	for _, c := range cases {
		_, err := Decode([]byte(c.in), 0)
		if !errors.Is(err, c.kind) {
			t.Errorf("%s: got %v want %v", c.name, err, c.kind)
		}
	}
}

func TestDepthLimit(t *testing.T) {
	ok := strings.Repeat("[", 64) + strings.Repeat("]", 64)
	if _, err := Decode([]byte(ok), 64); err != nil {
		t.Fatalf("depth 64 should pass: %v", err)
	}
	bad := strings.Repeat("[", 65) + strings.Repeat("]", 65)
	if _, err := Decode([]byte(bad), 64); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("depth 65 should fail: %v", err)
	}
}

func TestUnmarshalUnknownFields(t *testing.T) {
	var v struct {
		A int `json:"a"`
	}
	if err := Unmarshal([]byte(`{"a":1}`), &v); err != nil || v.A != 1 {
		t.Fatalf("unexpected: %v %v", err, v)
	}
	if err := Unmarshal([]byte(`{"a":1,"b":2}`), &v); err == nil {
		t.Fatal("unknown field accepted")
	}
	if err := Unmarshal([]byte(`{"a":1,"a":2}`), &v); err == nil {
		t.Fatal("duplicate accepted")
	}
}
