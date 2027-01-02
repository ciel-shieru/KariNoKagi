// Package jsonstrict provides KariNoKagi's shared strict JSON parser for all
// five untrusted-input trust boundaries (Pod admission webhooks
// [AdmissionReview / Pod payloads], attestation envelopes, MCP tool arguments,
// RFC 8785 JCS canonicalisation input, and Reviewer LLM decision output).
//
// It is a deliberate replacement for encoding/json.Decoder with
// DisallowUnknownFields(), which silently accepts three smuggling vectors at
// security boundaries (ADR 0009, ADR 0019): duplicate exact keys (last-wins),
// case-folded key variants, and lone UTF-16 surrogate escapes silently coerced
// to U+FFFD. Parse additionally enforces:
//
//   - exactly one JSON value with zero trailing data (ErrTrailingData);
//   - duplicate keys rejected at EVERY object level by decoded (post-escape)
//     exact-byte key identity, so {"a":1,"\u0061":2} collides (ErrDuplicateKey);
//   - valid UTF-8 required (ErrInvalidUTF8);
//   - lone UTF-16 surrogate \uXXXX escapes rejected before any decoder can
//     coerce them (ErrUnpairedSurrogate);
//   - bounded nesting depth, string length, array item count and raw byte size
//     (ErrDepthExceeded / ErrTooLarge);
//   - malformed or truncated JSON (ErrMalformedJSON).
//
// Key matching is case-EXACT and never case-folded: applying a caller-side
// exact-key allowlist on the returned map is the caller's job (this package
// only guarantees structural exactness).
//
// Syntax validation is delegated to the standard library token scanner so
// accepted/rejected syntax is identical to encoding/json across every
// KariNoKagi boundary (no parser differentials); this package only layers the
// strictness encoding/json lacks on top. Numbers default to float64 with the
// same non-finite rejection as the historical internal/attest parser, keeping
// RFC 8785 JCS output byte-identical; callers that re-marshal parsed maps for
// RFC 6902 JSONPatch diffs may set Limits.PreserveNumbers to receive verbatim
// json.Number values while keeping finiteness validation intact.
//
// SECURITY: every error returned by this package is one of the exported
// sentinel errors below with a fully static message. No untrusted key, value,
// character, or input content is ever embedded in an error string (standard
// library syntax errors can quote offending input characters, so they are
// mapped to ErrMalformedJSON instead of being propagated). Callers map
// sentinels to their own static user-facing messages with errors.Is.
package jsonstrict

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"unicode/utf8"
)

// Sentinel errors. All are static; compare with errors.Is. Error messages never
// contain untrusted content.
var (
	// ErrMalformedJSON indicates the payload is not a single syntactically valid
	// JSON value (bad syntax, truncation, BOM, control characters in strings,
	// non-finite or out-of-grammar numbers, empty or whitespace-only input).
	ErrMalformedJSON = errors.New("malformed JSON payload")
	// ErrDuplicateKey indicates an object contained the same exact key twice at
	// any nesting level (keys compared after JSON string unescaping).
	ErrDuplicateKey = errors.New("duplicate JSON object key")
	// ErrTrailingData indicates non-whitespace content after the first complete
	// JSON value (second value or garbage tokens).
	ErrTrailingData = errors.New("trailing data after JSON value")
	// ErrDepthExceeded indicates nesting deeper than Limits.MaxDepth.
	ErrDepthExceeded = errors.New("JSON nesting depth exceeded")
	// ErrInvalidUTF8 indicates the payload contains invalid UTF-8 bytes.
	ErrInvalidUTF8 = errors.New("JSON payload contains invalid UTF-8")
	// ErrUnpairedSurrogate indicates a lone UTF-16 surrogate escape
	// (\uD800..\uDFFF without a valid high+low pair) inside a JSON string.
	ErrUnpairedSurrogate = errors.New("unpaired UTF-16 surrogate escape in JSON string")
	// ErrNotObject indicates ParseObject received a valid JSON value that is not
	// an object (array, string, number, bool, or null).
	ErrNotObject = errors.New("JSON value is not an object")
	// ErrTooLarge indicates a configured limit was exceeded (raw byte size,
	// string rune count, or array item count).
	ErrTooLarge = errors.New("JSON payload exceeds configured limits")
)

// Limits bounds a single Parse/ParseObject call. Every numeric field <= 0
// means that dimension is unbounded; callers at security boundaries MUST set
// the bounds appropriate to their ingress (fail-closed at the call site).
type Limits struct {
	// MaxBytes caps len(raw). Exceeded => ErrTooLarge.
	MaxBytes int64
	// MaxDepth caps JSON value nesting. The top-level value is depth 0; a value
	// at depth > MaxDepth => ErrDepthExceeded. MaxDepth 64 therefore accepts up
	// to 65 nested containers, matching the historical internal/attest parser.
	MaxDepth int
	// MaxStringRunes caps the decoded rune count of any single JSON string,
	// including object keys.
	// Exceeded => ErrTooLarge.
	MaxStringRunes int
	// MaxItems caps the element count of any single JSON array. Exceeded =>
	// ErrTooLarge.
	MaxItems int
	// PreserveNumbers keeps numeric values as verbatim json.Number instead of
	// converting to float64. Numbers still undergo strict finiteness validation
	// via strconv.ParseFloat (rejecting 1e999/NaN/Inf as ErrMalformedJSON), so
	// callers re-marshaling maps for RFC 6902 JSONPatch diffs preserve exact
	// int64 values > 2^53 and lexical decimals (e.g., 1.50). Default false
	// continues returning float64.
	PreserveNumbers bool
}

// Parse decodes raw as exactly one strict JSON value with no trailing data.
// Duplicate object keys (by exact decoded key identity), invalid UTF-8, lone
// surrogate escapes, malformed JSON, and configured limit violations are
// rejected with the corresponding static sentinel error. Numbers decode to
// float64 (or verbatim json.Number when Limits.PreserveNumbers is true);
// non-finite or unrepresentable numbers are rejected as ErrMalformedJSON.
// Object keys preserve exact case; no case folding is applied anywhere.
func Parse(raw []byte, lim Limits) (any, error) {
	if lim.MaxBytes > 0 && int64(len(raw)) > lim.MaxBytes {
		return nil, ErrTooLarge
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, ErrMalformedJSON
	}
	if !utf8.Valid(raw) {
		return nil, ErrInvalidUTF8
	}
	if err := rejectUnpairedSurrogates(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeValue(dec, 0, lim)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrTrailingData
	}
	return val, nil
}

// ParseObject decodes raw as exactly one strict JSON object. Any non-object
// root yields ErrNotObject; all other Parse rejections apply unchanged.
func ParseObject(raw []byte, lim Limits) (map[string]any, error) {
	val, err := Parse(raw, lim)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, ErrNotObject
	}
	return obj, nil
}

func decodeValue(dec *json.Decoder, depth int, lim Limits) (any, error) {
	if lim.MaxDepth > 0 && depth > lim.MaxDepth {
		return nil, ErrDepthExceeded
	}
	tok, err := dec.Token()
	if err != nil {
		// Covers both truncation/missing values (io.EOF) and syntax errors;
		// standard library syntax errors may quote untrusted input characters,
		// so they are never propagated.
		return nil, ErrMalformedJSON
	}
	return decodeFromToken(dec, tok, depth, lim)
}

func decodeFromToken(dec *json.Decoder, tok json.Token, depth int, lim Limits) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, ErrMalformedJSON
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, ErrMalformedJSON
				}
				if lim.MaxStringRunes > 0 && utf8.RuneCountInString(key) > lim.MaxStringRunes {
					return nil, ErrTooLarge
				}
				// Exact decoded-key identity: \u-escaped keys collide with their
				// unescaped equivalents; case is significant.
				if _, dup := obj[key]; dup {
					return nil, ErrDuplicateKey
				}
				val, err := decodeValue(dec, depth+1, lim)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, ErrMalformedJSON
			}
			if endTok != json.Delim('}') {
				return nil, ErrMalformedJSON
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				if lim.MaxItems > 0 && len(arr) >= lim.MaxItems {
					return nil, ErrTooLarge
				}
				val, err := decodeValue(dec, depth+1, lim)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, ErrMalformedJSON
			}
			if endTok != json.Delim(']') {
				return nil, ErrMalformedJSON
			}
			return arr, nil
		default:
			return nil, ErrMalformedJSON
		}
	case json.Number:
		f, err := strconv.ParseFloat(t.String(), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, ErrMalformedJSON
		}
		if lim.PreserveNumbers {
			return t, nil
		}
		return f, nil
	case string:
		if lim.MaxStringRunes > 0 && utf8.RuneCountInString(t) > lim.MaxStringRunes {
			return nil, ErrTooLarge
		}
		return t, nil
	case bool, nil:
		return t, nil
	default:
		return nil, ErrMalformedJSON
	}
}

// rejectUnpairedSurrogates scans JSON string literals for \uXXXX escapes and
// rejects lone UTF-16 surrogates (U+D800..U+DFFF without a valid high+low
// pair) before any decoder can silently coerce them into U+FFFD (RFC 8785 /
// I-JSON). Malformed escape syntax is reported as ErrMalformedJSON.
func rejectUnpairedSurrogates(raw []byte) error {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return ErrMalformedJSON
		}
		next := raw[i+1]
		if next != 'u' {
			// Skip escaped character (including \\ and \").
			i++
			continue
		}
		u1, ok := parseHex4(raw, i+2)
		if !ok {
			return ErrMalformedJSON
		}
		i += 5 // loop increments i by 1, landing on byte after 4 hex digits
		switch {
		case u1 >= 0xD800 && u1 <= 0xDBFF:
			// High surrogate must be immediately followed by a low surrogate
			// \uDC00..\uDFFF.
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return ErrUnpairedSurrogate
			}
			u2, ok2 := parseHex4(raw, i+3)
			if !ok2 || u2 < 0xDC00 || u2 > 0xDFFF {
				return ErrUnpairedSurrogate
			}
			i += 6
		case u1 >= 0xDC00 && u1 <= 0xDFFF:
			return ErrUnpairedSurrogate
		}
	}
	return nil
}

func parseHex4(b []byte, start int) (uint16, bool) {
	if start+4 > len(b) {
		return 0, false
	}
	var out uint16
	for j := range 4 {
		c := b[start+j]
		var nibble uint16
		switch {
		case c >= '0' && c <= '9':
			nibble = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			nibble = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			nibble = uint16(c-'A') + 10
		default:
			return 0, false
		}
		out = (out << 4) | nibble
	}
	return out, true
}
