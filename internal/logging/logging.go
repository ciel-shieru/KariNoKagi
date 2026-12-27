// Package logging provides structured JSON logging (log/slog) and fail-closed
// secret/prompt redaction primitives for KariNoKagi.
package logging

import (
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
)

// RedactedValue is the canonical placeholder emitted whenever a sensitive value
// is formatted, serialized, or logged.
const RedactedValue = "[REDACTED]"

// Secret wraps a sensitive credential string behind an unexported closure so it
// can never accidentally leak into logs, fmt formatting (including %v/%+v/%#v
// on structs with unexported Secret fields), JSON/text serialization, or CLI
// help output.
type Secret struct {
	getter func() string
}

// Redacted is an alias for Secret for redacting sensitive non-credential
// payloads such as verified user prompts.
type Redacted = Secret

// NewSecret constructs a Secret holding raw. An empty string returns the zero
// Secret value (IsSet() == false, Value() == "").
func NewSecret(raw string) Secret {
	if raw == "" {
		return Secret{}
	}
	v := raw
	return Secret{getter: func() string { return v }}
}

// NewRedacted constructs a Redacted value holding raw.
func NewRedacted(raw string) Redacted {
	return NewSecret(raw)
}

// Value returns the underlying sensitive string for intentional use at a
// security boundary (for example, setting an outbound Authorization header).
func (s Secret) Value() string {
	if s.getter == nil {
		return ""
	}
	return s.getter()
}

// IsSet reports whether the secret holds a non-empty value.
func (s Secret) IsSet() bool {
	return s.Value() != ""
}

// ConstantTimeEqual compares two secrets in constant time.
func (s Secret) ConstantTimeEqual(other Secret) bool {
	return subtle.ConstantTimeCompare([]byte(s.Value()), []byte(other.Value())) == 1
}

// String implements fmt.Stringer and always returns RedactedValue.
func (s Secret) String() string {
	return RedactedValue
}

// GoString implements fmt.GoStringer and always returns RedactedValue.
func (s Secret) GoString() string {
	return RedactedValue
}

// LogValue implements slog.LogValuer and always returns RedactedValue.
func (s Secret) LogValue() slog.Value {
	return slog.StringValue(RedactedValue)
}

// MarshalText implements encoding.TextMarshaler and always emits RedactedValue.
func (s Secret) MarshalText() ([]byte, error) {
	return []byte(RedactedValue), nil
}

// MarshalJSON implements json.Marshaler and always emits "[REDACTED]".
func (s Secret) MarshalJSON() ([]byte, error) {
	return []byte(`"` + RedactedValue + `"`), nil
}

// UnmarshalText implements encoding.TextUnmarshaler for env-var parsing.
func (s *Secret) UnmarshalText(text []byte) error {
	*s = NewSecret(string(text))
	return nil
}

// Set implements pflag.Value so CLI flags can bind directly to Secret fields
// without exposing default values through String().
func (s *Secret) Set(v string) error {
	*s = NewSecret(v)
	return nil
}

// Type implements pflag.Value.
func (s Secret) Type() string {
	return "secret"
}

// ParseLevel parses a log level name (debug, info, warn/warning, error) and
// fails closed on unknown or empty values.
func ParseLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q: must be one of debug, info, warn, error", raw)
	}
}

// NewJSONHandler constructs KariNoKagi's structured JSON slog.Handler with
// defense-in-depth attribute redaction. If w is nil, os.Stdout is used.
func NewJSONHandler(w io.Writer, level slog.Leveler) slog.Handler {
	if w == nil {
		w = os.Stdout
	}
	if level == nil {
		level = slog.LevelInfo
	}
	return slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level:       level,
		ReplaceAttr: redactSensitiveAttr,
	})
}

// NewLogger constructs a *slog.Logger backed by NewJSONHandler.
func NewLogger(w io.Writer, level slog.Leveler) *slog.Logger {
	return slog.New(NewJSONHandler(w, level))
}

func redactSensitiveAttr(_ []string, a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if a.Key != "" && isSensitiveKey(a.Key) {
		return slog.String(a.Key, RedactedValue)
	}
	if a.Value.Kind() == slog.KindAny {
		if scrubbed, ok := scrubAny(a.Value.Any()); ok {
			return slog.Any(a.Key, scrubbed)
		}
	}
	return a
}

func scrubAny(v any) (any, bool) {
	switch m := v.(type) {
	case http.Header:
		return scrubStringSliceMap(m), true
	case map[string][]string:
		return scrubStringSliceMap(m), true
	case map[string]string:
		out := make(map[string]string, len(m))
		for k, val := range m {
			if isSensitiveKey(k) {
				out[k] = RedactedValue
			} else {
				out[k] = val
			}
		}
		return out, true
	case map[string]any:
		return scrubAnyMap(m), true
	default:
		return nil, false
	}
}

func scrubStringSliceMap(m map[string][]string) map[string][]string {
	out := make(map[string][]string, len(m))
	for k, vals := range m {
		if isSensitiveKey(k) {
			out[k] = []string{RedactedValue}
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

func scrubAnyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, val := range m {
		if isSensitiveKey(k) {
			out[k] = RedactedValue
			continue
		}
		if nested, ok := scrubAny(val); ok {
			out[k] = nested
			continue
		}
		if sliceVal, ok := val.([]any); ok {
			cp := make([]any, len(sliceVal))
			for i, item := range sliceVal {
				if nestedItem, ok := scrubAny(item); ok {
					cp[i] = nestedItem
				} else {
					cp[i] = item
				}
			}
			out[k] = cp
			continue
		}
		out[k] = val
	}
	return out
}

func isSensitiveKey(key string) bool {
	norm := strings.ToLower(key)
	norm = strings.ReplaceAll(norm, "_", "")
	norm = strings.ReplaceAll(norm, "-", "")

	switch norm {
	case "authorization", "bearer", "token", "secret", "password", "passwd", "apikey", "prompt", "jwt", "cookie", "setcookie":
		return true
	}

	sensitiveSubstrings := []string{
		"password",
		"passwd",
		"secret",
		"apikey",
		"privatekey",
		"userprompt",
		"bearertoken",
		"accesstoken",
		"bottoken",
		"callbacktoken",
		"authorization",
		"userkey",
		"jwt",
		"cookie",
	}
	for _, sub := range sensitiveSubstrings {
		if strings.Contains(norm, sub) && !strings.HasSuffix(norm, "hash") {
			return true
		}
	}

	return strings.HasSuffix(norm, "token") || strings.HasSuffix(norm, "prompt")
}
