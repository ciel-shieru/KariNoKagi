// Package attest provides canonical tool-input hashing, single-use in-memory
// attestation storage, and ephemeral RAM-only user prompt storage for KariNoKagi.
package attest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// KariNoKagi's exact 5 MCP tool names (PLAN.md §4.2 & §5).
const (
	ToolRequestNetworkAccess     = "request_network_access"
	ToolListActiveNetworkAccess  = "list_active_network_access"
	ToolListDeniedNetworkAccess  = "list_denied_network_access"
	ToolListExpiredNetworkAccess = "list_expired_network_access"
	ToolRevokeNetworkAccess      = "revoke_network_access"

	// AttestationIDField is the optional top-level reserved key injected by
	// PreToolUse harness hooks that support input rewriting.
	AttestationIDField = "_attestation_id"

	maxJSONDepth = 64
)

var (
	// ErrInvalidToolName indicates an unrecognized or malformed MCP tool name.
	ErrInvalidToolName = errors.New("invalid karinokagi tool name")
	// ErrInvalidInput indicates malformed, non-object, or disallowed tool input JSON.
	ErrInvalidInput = errors.New("invalid tool input JSON")
)

// NormalizeToolName strips a single optional "mcp__karinokagi__" or
// "karinokagi_" prefix and validates against KariNoKagi's exact 5 tools.
func NormalizeToolName(raw string) (string, error) {
	name := raw
	switch {
	case strings.HasPrefix(name, "mcp__karinokagi__"):
		name = strings.TrimPrefix(name, "mcp__karinokagi__")
	case strings.HasPrefix(name, "karinokagi_"):
		name = strings.TrimPrefix(name, "karinokagi_")
	}

	switch name {
	case ToolRequestNetworkAccess,
		ToolListActiveNetworkAccess,
		ToolListDeniedNetworkAccess,
		ToolListExpiredNetworkAccess,
		ToolRevokeNetworkAccess:
		return name, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidToolName, raw)
	}
}

// CanonicalizeAndHash validates and normalizes toolName, parses rawArgs as a
// strict JSON object (rejecting duplicate keys, trailing tokens, and deep
// nesting), extracts and strips any optional top-level "_attestation_id"
// string field (failing closed if non-string or empty), canonicalizes
// (normalizedToolName, cleanedInput) via RFC 8785 JCS, and returns the
// lowercase hex SHA-256 digest.
func CanonicalizeAndHash(toolName string, rawArgs json.RawMessage) (normalizedTool, attestationID, canonicalHash string, err error) {
	normalizedTool, err = NormalizeToolName(toolName)
	if err != nil {
		return "", "", "", err
	}

	val, err := parseStrictJSON(rawArgs)
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	obj, ok := val.(map[string]any)
	if !ok {
		return "", "", "", fmt.Errorf("%w: tool input must be a JSON object", ErrInvalidInput)
	}

	if rawID, present := obj[AttestationIDField]; present {
		idStr, isString := rawID.(string)
		if !isString || strings.TrimSpace(idStr) == "" || strings.TrimSpace(idStr) != idStr {
			return "", "", "", fmt.Errorf("%w: %s must be a non-empty string", ErrInvalidInput, AttestationIDField)
		}
		attestationID = idStr
		delete(obj, AttestationIDField)
	}

	envelope := map[string]any{
		"tool_name":  normalizedTool,
		"tool_input": obj,
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, envelope); err != nil {
		return "", "", "", fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	sum := sha256.Sum256(buf.Bytes())
	return normalizedTool, attestationID, hex.EncodeToString(sum[:]), nil
}

// CanonicalizeJSON parses raw JSON strictly (rejecting duplicate object keys
// and trailing tokens) and emits its RFC 8785 JCS canonical representation.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	val, err := parseStrictJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, val); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	return buf.Bytes(), nil
}

func parseStrictJSON(raw []byte) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("empty JSON payload")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid UTF-8")
	}
	if err := rejectUnpairedSurrogates(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON content")
	}
	return val, nil
}

// rejectUnpairedSurrogates scans JSON string literals for \uXXXX escapes and
// rejects lone UTF-16 surrogates (U+D800..U+DFFF without a valid high+low pair)
// before encoding/json can silently coerce them into U+FFFD (RFC 8785 / I-JSON).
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
			return errors.New("unterminated JSON escape sequence")
		}
		next := raw[i+1]
		if next != 'u' {
			// Skip escaped character (including \\ and \").
			i++
			continue
		}
		u1, ok := parseHex4(raw, i+2)
		if !ok {
			return errors.New("invalid \\uXXXX escape sequence")
		}
		i += 5 // loop increments i by 1, landing on byte after 4 hex digits
		switch {
		case u1 >= 0xD800 && u1 <= 0xDBFF:
			// High surrogate must be immediately followed by a low surrogate \uDC00..\uDFFF.
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return errors.New("unpaired UTF-16 high surrogate escape")
			}
			u2, ok2 := parseHex4(raw, i+3)
			if !ok2 || u2 < 0xDC00 || u2 > 0xDFFF {
				return errors.New("unpaired UTF-16 high surrogate escape")
			}
			i += 6
		case u1 >= 0xDC00 && u1 <= 0xDFFF:
			return errors.New("unpaired UTF-16 low surrogate escape")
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

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("JSON nesting exceeds maximum depth %d", maxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return decodeFromToken(dec, tok, depth)
}

func decodeFromToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("expected string object key")
				}
				if _, dup := obj[key]; dup {
					return nil, fmt.Errorf("duplicate JSON object key %q", key)
				}
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if endTok != json.Delim('}') {
				return nil, errors.New("expected closing '}'")
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if endTok != json.Delim(']') {
				return nil, errors.New("expected closing ']'")
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", t)
		}
	case json.Number:
		f, err := strconv.ParseFloat(t.String(), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("invalid or non-finite JSON number %q", t.String())
		}
		return f, nil
	case string, bool, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("unsupported JSON token type %T", tok)
	}
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case float64:
		s, err := formatECMAScriptNumber(val)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case string:
		writeCanonicalString(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)

		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical value type %T", v)
	}
	return nil
}

// compareUTF16 compares two UTF-8 strings by their UTF-16 code unit sequence
// per RFC 8785 §3.2.3.
func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	// Fast path for pure ASCII strings where UTF-8 order == UTF-16 order.
	if isASCII(a) && isASCII(b) {
		return strings.Compare(a, b)
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	return slices.Compare(ua, ub)
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// writeCanonicalString serializes a JSON string per RFC 8785 §3.2.2.2 without
// HTML-escaping '<', '>', or '&'.
func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				_, _ = fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// formatECMAScriptNumber formats an IEEE-754 float64 using ECMAScript
// Number.prototype.toString() rules per RFC 8785 §3.2.2.3.
func formatECMAScriptNumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite float %v", f)
	}
	if f == 0 {
		return "0", nil
	}

	var sign string
	if f < 0 {
		sign = "-"
		f = -f
	}

	// FormatFloat with 'e' and prec=-1 produces shortest round-trip digits:
	// e.g. "1.23e+05" or "4e-07" or "5e+00".
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	mantStr, expStr, ok := strings.Cut(sci, "e")
	if !ok {
		return "", fmt.Errorf("unexpected scientific format %q", sci)
	}
	exp, err := strconv.Atoi(expStr)
	if err != nil {
		return "", err
	}

	digits := strings.ReplaceAll(mantStr, ".", "")
	k := len(digits)
	n := exp + 1

	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k), nil
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:], nil
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits, nil
	default:
		mantissa := digits[:1]
		if k > 1 {
			mantissa += "." + digits[1:]
		}
		if exp >= 0 {
			return sign + mantissa + "e+" + strconv.Itoa(exp), nil
		}
		return sign + mantissa + "e-" + strconv.Itoa(-exp), nil
	}
}
