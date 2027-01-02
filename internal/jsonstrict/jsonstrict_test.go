package jsonstrict_test

// Contract tests for the shared strict JSON parser (PLAN.md §2.5, §5.3, ADR
// 0009). These pin the structural guarantees every KariNoKagi trust boundary
// relies on: duplicate-free exact-key identity at every object level, single
// value with no trailing data, valid UTF-8, no lone surrogate escapes,
// bounded depth/strings/items/bytes, and static sentinel-only errors that never
// reflect untrusted content.

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"karinokagi.jjgadgets.tech/internal/jsonstrict"
)

// defaultLimits is the permissive baseline used by most tests; individual
// bound tests override the relevant field.
func defaultLimits() jsonstrict.Limits {
	return jsonstrict.Limits{MaxDepth: 64}
}

func TestParseAcceptsValidJSON(t *testing.T) {
	t.Parallel()

	cases := []string{
		`{}`,
		`[]`,
		`null`,
		`true`,
		`false`,
		`42`,
		`-0`,
		`1.5`,
		`1e21`,
		`"hello"`,
		"  \n\t {\"a\": 1} \t ", // whitespace padding
		`{"b":1,"a":2,"C":[true,null,{"d":[]}]}`,
		`{"\u0061":1,"\u00e9":2}`,    // escaped keys decode normally
		`{"emoji":"\ud83d\ude00"}`,   // valid surrogate PAIR
		`{"esc":"a\\\"b\\tc\u001f"}`, // string escapes
		`{"mixed":"\u0041\u0042"}`,   // AB
		`[1,[2,[3,[4,[]]]]]`,
		strings.Repeat(`{"a":`, 64) + `1` + strings.Repeat(`}`, 64), // depth 65 values OK at MaxDepth 64
	}
	for i, raw := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			val, err := jsonstrict.Parse([]byte(raw), defaultLimits())
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", raw, err)
			}
			_ = val
		})
	}
}

func TestParseDecodedTypes(t *testing.T) {
	t.Parallel()

	val, err := jsonstrict.Parse([]byte(`{"s":"x","n":4.43e2,"z":-0,"b":true,"nil":null,"arr":[1,"two"],"obj":{"k":[]}}`), defaultLimits())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		t.Fatalf("root type = %T, want map[string]any", val)
	}
	if obj["s"] != "x" {
		t.Errorf("s = %#v", obj["s"])
	}
	f, ok := obj["n"].(float64)
	if !ok || f != 443 {
		t.Errorf("n = %#v, want float64(443)", obj["n"])
	}
	z, ok := obj["z"].(float64)
	if !ok || z != 0 || math.Signbit(z) != true {
		t.Errorf("z = %#v, want negative-zero float64", obj["z"])
	}
	if obj["b"] != true || obj["nil"] != nil {
		t.Errorf("b/nil = %#v/%#v", obj["b"], obj["nil"])
	}
	if _, ok := obj["arr"].([]any); !ok {
		t.Errorf("arr type = %T, want []any", obj["arr"])
	}
	nested, ok := obj["obj"].(map[string]any)
	if !ok || nested["k"] == nil {
		t.Errorf("obj = %#v", obj["obj"])
	}
}

func TestParseRejectsDuplicateKeysAtEveryLevel(t *testing.T) {
	t.Parallel()

	cases := []struct{ name, raw string }{
		{name: "top-level exact", raw: `{"a":1,"a":2}`},
		{name: "top-level escaped duplicate", raw: `{"a":1,"\u0061":2}`},
		{name: "escaped then raw duplicate", raw: `{"\u0061":1,"a":2}`},
		{name: "nested object duplicate", raw: `{"o":{"b":1,"b":2}}`},
		{name: "duplicate inside array element", raw: `[{"a":1,"a":2}]`},
		{name: "deep duplicate", raw: `{"a":{"b":{"c":1,"c":2}}}`},
		{name: "duplicate key with different value types", raw: `{"a":1,"a":"two"}`},
		{name: "duplicate in last position", raw: `{"a":1,"b":2,"b":3}`},
		{name: "escaped duplicate in nested key", raw: `{"o":{"\u0061":1,"a":2}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := jsonstrict.Parse([]byte(tc.raw), defaultLimits())
			if !errors.Is(err, jsonstrict.ErrDuplicateKey) {
				t.Fatalf("Parse(%q) err = %v, want ErrDuplicateKey", tc.raw, err)
			}
		})
	}
}

func TestParseCaseAndWhitespaceDistinctKeysAreNotDuplicates(t *testing.T) {
	t.Parallel()

	// Exact-byte key identity: case differences and whitespace differences are
	// DISTINCT keys (case folding is the caller allowlist's job, not the parser's).
	cases := []string{
		`{"a":1,"A":2}`,
		`{"a":1,"a ":2}`,
		`{" a":1,"a":2}`,
		`{"\u0061":1,"b":2}`, // single escaped key is fine
	}
	for i, raw := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			obj, err := jsonstrict.ParseObject([]byte(raw), defaultLimits())
			if err != nil {
				t.Fatalf("ParseObject(%q) unexpected error: %v", raw, err)
			}
			if len(obj) != 2 {
				t.Fatalf("ParseObject(%q) keys = %d, want 2", raw, len(obj))
			}
		})
	}
}

func TestParseRejectsTrailingData(t *testing.T) {
	t.Parallel()

	cases := []string{
		`{}{}`,
		`{} {}`,
		`{} trailing`,
		`{} 42`,
		`{} "x"`,
		`{} null`,
		`{"a":1}{"a":2}`,
		`[] []`,
		`null null`,
		`42 43`,
		"{}\ufeff", // BOM after the value is trailing content
	}
	for i, raw := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			_, err := jsonstrict.Parse([]byte(raw), defaultLimits())
			if !errors.Is(err, jsonstrict.ErrTrailingData) {
				t.Fatalf("Parse(%q) err = %v, want ErrTrailingData", raw, err)
			}
		})
	}
}

func TestParseRejectsMalformedJSON(t *testing.T) {
	t.Parallel()

	cases := []struct{ name, raw string }{
		{name: "empty", raw: ``},
		{name: "whitespace only", raw: "  \t \n "},
		{name: "truncated object", raw: `{"a":`},
		{name: "truncated string", raw: `{"a":"x`},
		{name: "truncated array", raw: `[1,`},
		{name: "BOM prefix", raw: "\ufeff{}"},
		{name: "control char in key", raw: "{\"\x01a\":1}"},
		{name: "tab inside key", raw: "{\"\ta\":1}"},
		{name: "single-quoted string", raw: `{'a':1}`},
		{name: "unquoted key", raw: `{a:1}`},
		{name: "trailing comma object", raw: `{"a":1,}`},
		{name: "trailing comma array", raw: `[1,]`},
		{name: "leading zero number", raw: `{"a":01}`},
		{name: "plus sign number", raw: `{"a":+1}`},
		{name: "dot number", raw: `{"a":.5}`},
		{name: "nan literal", raw: `NaN`},
		{name: "infinity literal", raw: `Infinity`},
		{name: "overflow number", raw: `{"a":1e999}`},
		{name: "negative overflow number", raw: `{"a":-1e999}`},
		{name: "unterminated escape", raw: `{"a":"x\`},
		{name: "invalid hex escape", raw: `{"a":"\uZZZZ"}`},
		{name: "truncated hex escape", raw: `{"a":"\u12`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := jsonstrict.Parse([]byte(tc.raw), defaultLimits())
			if err == nil {
				t.Fatalf("Parse(%q) accepted malformed input", tc.raw)
			}
			if !errors.Is(err, jsonstrict.ErrMalformedJSON) {
				t.Fatalf("Parse(%q) err = %v, want ErrMalformedJSON", tc.raw, err)
			}
		})
	}
}

func TestParseRejectsInvalidUTF8(t *testing.T) {
	t.Parallel()

	cases := []string{
		"{\"a\":\"" + string([]byte{0xff}) + "\"}",
		"{\"a\":\"" + string([]byte{0xc3}) + "\"}", // truncated two-byte sequence
		string([]byte{0xed, 0xa0, 0x80}),           // encoded surrogate (UTF-8 form of D800)
	}
	for i, raw := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			_, err := jsonstrict.Parse([]byte(raw), defaultLimits())
			if !errors.Is(err, jsonstrict.ErrInvalidUTF8) {
				t.Fatalf("Parse err = %v, want ErrInvalidUTF8", err)
			}
		})
	}
}

func TestParseRejectsUnpairedSurrogates(t *testing.T) {
	t.Parallel()

	cases := []struct{ name, raw string }{
		{name: "lone high surrogate", raw: `{"a":"\ud800"}`},
		{name: "lone low surrogate", raw: `{"a":"\udc00"}`},
		{name: "high surrogate then plain char", raw: `{"a":"\ud800abc"}`},
		{name: "two high surrogates", raw: `{"a":"\ud800\ud801"}`},
		{name: "reversed pair", raw: `{"a":"\udc00\ud800"}`},
		{name: "high then non-surrogate low", raw: `{"a":"\ud800\u0041"}`},
		{name: "surrogate in key", raw: `{"\ud801":1}`},
		{name: "surrogate deep in structure", raw: `{"a":[{"b":"\udff0"}]}`},
		{name: "valid pair rejected nothing - control", raw: `{"a":"\ud83d\ude00"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := jsonstrict.Parse([]byte(tc.raw), defaultLimits())
			if strings.HasPrefix(tc.name, "valid pair") {
				if err != nil {
					t.Fatalf("valid surrogate pair must be accepted, got %v", err)
				}
				return
			}
			if !errors.Is(err, jsonstrict.ErrUnpairedSurrogate) {
				t.Fatalf("Parse(%q) err = %v, want ErrUnpairedSurrogate", tc.raw, err)
			}
		})
	}
}

func TestParseDepthBound(t *testing.T) {
	t.Parallel()

	t.Run("MaxDepth 64 accepts 65 nested objects", func(t *testing.T) {
		raw := strings.Repeat(`{"a":`, 64) + `1` + strings.Repeat(`}`, 64)
		if _, err := jsonstrict.Parse([]byte(raw), jsonstrict.Limits{MaxDepth: 64}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("MaxDepth 64 rejects 66 nested objects", func(t *testing.T) {
		raw := strings.Repeat(`{"a":`, 65) + `1` + strings.Repeat(`}`, 65)
		_, err := jsonstrict.Parse([]byte(raw), jsonstrict.Limits{MaxDepth: 64})
		if !errors.Is(err, jsonstrict.ErrDepthExceeded) {
			t.Fatalf("err = %v, want ErrDepthExceeded", err)
		}
	})
	t.Run("deep arrays bounded too", func(t *testing.T) {
		raw := strings.Repeat(`[`, 10000) + `1` + strings.Repeat(`]`, 10000)
		_, err := jsonstrict.Parse([]byte(raw), jsonstrict.Limits{MaxDepth: 64})
		if !errors.Is(err, jsonstrict.ErrDepthExceeded) {
			t.Fatalf("err = %v, want ErrDepthExceeded", err)
		}
	})
	t.Run("custom small MaxDepth", func(t *testing.T) {
		lim := jsonstrict.Limits{MaxDepth: 2}
		if _, err := jsonstrict.Parse([]byte(`{"a":{"b":1}}`), lim); err != nil {
			t.Fatalf("depth-2 object rejected unexpectedly: %v", err)
		}
		if _, err := jsonstrict.Parse([]byte(`{"a":{"b":{"c":1}}}`), lim); !errors.Is(err, jsonstrict.ErrDepthExceeded) {
			t.Fatalf("err = %v, want ErrDepthExceeded", err)
		}
	})
}

func TestParseMaxBytes(t *testing.T) {
	t.Parallel()

	// Exactly MaxBytes is accepted; MaxBytes+1 is rejected.
	raw := `{"a":"` + strings.Repeat("x", 96) + `"}` // 106 bytes
	if _, err := jsonstrict.Parse([]byte(raw), jsonstrict.Limits{MaxBytes: int64(len(raw)), MaxDepth: 64}); err != nil {
		t.Fatalf("exact MaxBytes rejected: %v", err)
	}
	_, err := jsonstrict.Parse([]byte(raw), jsonstrict.Limits{MaxBytes: int64(len(raw) - 1), MaxDepth: 64})
	if !errors.Is(err, jsonstrict.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestParseMaxStringRunes(t *testing.T) {
	t.Parallel()

	lim := jsonstrict.Limits{MaxDepth: 64, MaxStringRunes: 4}
	if _, err := jsonstrict.Parse([]byte(`{"a":"abcd"}`), lim); err != nil {
		t.Fatalf("exact rune bound rejected: %v", err)
	}
	_, err := jsonstrict.Parse([]byte(`{"a":"abcde"}`), lim)
	if !errors.Is(err, jsonstrict.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	// Runes, not bytes: a 4-rune multi-byte string fits under bound 4.
	if _, err := jsonstrict.Parse([]byte(`{"a":"\u00e9\u00e9\u00e9\u00e9"}`), lim); err != nil {
		t.Fatalf("4-rune multibyte string rejected: %v", err)
	}
	// Keys count as strings too.
	_, err = jsonstrict.Parse([]byte(`{"abcde":1}`), lim)
	if !errors.Is(err, jsonstrict.ErrTooLarge) {
		t.Fatalf("oversized key err = %v, want ErrTooLarge", err)
	}
}

func TestParseMaxItems(t *testing.T) {
	t.Parallel()

	lim := jsonstrict.Limits{MaxDepth: 64, MaxItems: 3}
	if _, err := jsonstrict.Parse([]byte(`[1,2,3]`), lim); err != nil {
		t.Fatalf("exact item bound rejected: %v", err)
	}
	_, err := jsonstrict.Parse([]byte(`[1,2,3,4]`), lim)
	if !errors.Is(err, jsonstrict.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	_, err = jsonstrict.Parse([]byte(`{"a":[1,2,3,4]}`), lim)
	if !errors.Is(err, jsonstrict.ErrTooLarge) {
		t.Fatalf("nested array err = %v, want ErrTooLarge", err)
	}
}

func TestParseObjectRejectsNonObjects(t *testing.T) {
	t.Parallel()

	cases := []string{`[1,2]`, `"x"`, `42`, `null`, `true`, ``}
	for i, raw := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			_, err := jsonstrict.ParseObject([]byte(raw), defaultLimits())
			if raw == `` {
				if !errors.Is(err, jsonstrict.ErrMalformedJSON) {
					t.Fatalf("empty err = %v, want ErrMalformedJSON", err)
				}
				return
			}
			if !errors.Is(err, jsonstrict.ErrNotObject) {
				t.Fatalf("ParseObject(%q) err = %v, want ErrNotObject", raw, err)
			}
		})
	}
}

func TestParseObjectAcceptsObjects(t *testing.T) {
	t.Parallel()

	obj, err := jsonstrict.ParseObject([]byte(`{"a":1}`), defaultLimits())
	if err != nil {
		t.Fatalf("ParseObject: %v", err)
	}
	if len(obj) != 1 || obj["a"] == nil {
		t.Fatalf("obj = %#v", obj)
	}
}

// TestSentinelErrorsNeverReflectInput pins the security invariant that error
// strings are static: untrusted keys, values, and characters must never appear
// in returned errors (callers log/forward them).
func TestSentinelErrorsNeverReflectInput(t *testing.T) {
	t.Parallel()

	const marker = "SECRET_SYNTHETIC_MARKER_91357"
	cases := []string{
		`{"` + marker + `":1,"` + marker + `":2}`, // duplicate key = the marker
		`{"a":"` + marker + `","a":"x"}`,          // duplicate with marker value
		`{"a":1,"` + marker + `":}`,               // truncated; marker key
		`{"a":1} ` + marker,                       // trailing marker token
		`{"a":` + marker + `}`,                    // malformed value
		`"` + marker + `"`,                        // bare marker string parses (no error) - skip below
		string([]byte{0xff}) + marker,             // invalid UTF-8 before marker
	}
	for i, raw := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			_, err := jsonstrict.Parse([]byte(raw), defaultLimits())
			if err == nil {
				return // bare valid values legitimately parse
			}
			if strings.Contains(err.Error(), marker) {
				t.Fatalf("SECURITY VIOLATION: marker reflected into error: %v", err)
			}
		})
	}
}

func TestSentinelErrorsAreStaticStrings(t *testing.T) {
	t.Parallel()

	sentinels := []error{
		jsonstrict.ErrMalformedJSON,
		jsonstrict.ErrDuplicateKey,
		jsonstrict.ErrTrailingData,
		jsonstrict.ErrDepthExceeded,
		jsonstrict.ErrInvalidUTF8,
		jsonstrict.ErrUnpairedSurrogate,
		jsonstrict.ErrNotObject,
		jsonstrict.ErrTooLarge,
	}
	for _, err := range sentinels {
		if err == nil || err.Error() == "" {
			t.Fatalf("nil or empty sentinel")
		}
		if !errors.Is(err, err) {
			t.Fatalf("sentinel not errors.Is-compatible: %v", err)
		}
	}
}

func TestParseUnlimitedZeroMeansNoBound(t *testing.T) {
	t.Parallel()

	// Zero-valued Limits fields mean unbounded for that dimension.
	lim := jsonstrict.Limits{}
	raw := strings.Repeat(`[`, 200) + `1` + strings.Repeat(`]`, 200)
	if _, err := jsonstrict.Parse([]byte(raw), lim); err != nil {
		t.Fatalf("unbounded limits rejected deep input: %v", err)
	}
}

func TestParsePreserveNumbers(t *testing.T) {
	t.Parallel()

	raw := `{"i32":1000000000,"over53":9007199254740993,"max64":9223372036854775807,"oneZero":1.0,"pi":3.140,"negZero":-0}`

	t.Run("PreserveNumbers true returns exact json.Number", func(t *testing.T) {
		lim := jsonstrict.Limits{MaxDepth: 64, PreserveNumbers: true}
		obj, err := jsonstrict.ParseObject([]byte(raw), lim)
		if err != nil {
			t.Fatalf("ParseObject(PreserveNumbers=true): %v", err)
		}
		want := map[string]string{
			"i32":     "1000000000",
			"over53":  "9007199254740993",
			"max64":   "9223372036854775807",
			"oneZero": "1.0",
			"pi":      "3.140",
			"negZero": "-0",
		}
		for k, wantLex := range want {
			num, ok := obj[k].(json.Number)
			if !ok {
				t.Fatalf("key %q decoded as %T, want json.Number", k, obj[k])
			}
			if num.String() != wantLex {
				t.Errorf("key %q = %q, want verbatim %q", k, num.String(), wantLex)
			}
		}
	})

	t.Run("PreserveNumbers true still rejects non-finite numbers", func(t *testing.T) {
		lim := jsonstrict.Limits{MaxDepth: 64, PreserveNumbers: true}
		for _, bad := range []string{`{"a":1e999}`, `{"a":-1e999}`, `1e999`, `-1e999`} {
			if _, err := jsonstrict.Parse([]byte(bad), lim); !errors.Is(err, jsonstrict.ErrMalformedJSON) {
				t.Errorf("Parse(%q, PreserveNumbers=true) err = %v, want ErrMalformedJSON", bad, err)
			}
		}
	})

	t.Run("PreserveNumbers false default returns float64", func(t *testing.T) {
		obj, err := jsonstrict.ParseObject([]byte(raw), defaultLimits())
		if err != nil {
			t.Fatalf("ParseObject(default): %v", err)
		}
		for k, v := range obj {
			if _, ok := v.(float64); !ok {
				t.Errorf("default PreserveNumbers key %q decoded as %T, want float64", k, v)
			}
		}
	})
}
