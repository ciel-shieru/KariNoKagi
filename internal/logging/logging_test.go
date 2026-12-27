package logging

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func TestParseLevel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in      string
		want    slog.Level
		wantErr bool
	}{
		{in: "debug", want: slog.LevelDebug},
		{in: "DEBUG", want: slog.LevelDebug},
		{in: "info", want: slog.LevelInfo},
		{in: " info ", want: slog.LevelInfo},
		{in: "warn", want: slog.LevelWarn},
		{in: "warning", want: slog.LevelWarn},
		{in: "error", want: slog.LevelError},
		{in: "", wantErr: true},
		{in: "trace", wantErr: true},
		{in: "verbose", wantErr: true},
	}

	for _, tc := range cases {
		got, err := ParseLevel(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseLevel(%q) expected error, got %v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseLevel(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseLevel(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestSecretRedactionAcrossInterfacesAndUnexportedStructFields(t *testing.T) {
	t.Parallel()

	const raw = "sk-live-super-secret-value-987654321"
	s := NewSecret(raw)
	r := NewRedacted(raw)

	if s.Value() != raw {
		t.Fatalf("Secret.Value() = %q, want %q", s.Value(), raw)
	}
	if !s.IsSet() {
		t.Fatalf("Secret.IsSet() = false, want true")
	}
	var zero Secret
	if zero.IsSet() || zero.Value() != "" {
		t.Fatalf("zero Secret must be unset and empty")
	}
	if NewSecret("").IsSet() {
		t.Fatalf("NewSecret(\"\").IsSet() = true, want false")
	}
	if !s.ConstantTimeEqual(r) {
		t.Errorf("ConstantTimeEqual(same) = false, want true")
	}
	if s.ConstantTimeEqual(NewSecret("other")) {
		t.Errorf("ConstantTimeEqual(different) = true, want false")
	}

	// Unexported struct field reflection protection (fmt does NOT call String/GoString on unexported fields!).
	type internalClient struct {
		endpoint string
		apiKey   Secret
		prompt   Redacted
	}
	clientVal := internalClient{
		endpoint: "https://api.example.org",
		apiKey:   s,
		prompt:   r,
	}

	for name, out := range map[string]string{
		"String":               s.String(),
		"GoString":             s.GoString(),
		"Redacted":             r.String(),
		"fmt_%s":               fmt.Sprintf("secret=%s", s),
		"fmt_%v":               fmt.Sprintf("%v", s),
		"fmt_%+v":              fmt.Sprintf("%+v", s),
		"fmt_%#v":              fmt.Sprintf("%#v", s),
		"fmt_%q":               fmt.Sprintf("%q", s),
		"LogValue":             s.LogValue().String(),
		"RedactedLogV":         r.LogValue().String(),
		"unexported_struct_%v": fmt.Sprintf("%v", clientVal),
		"unexported_struct_+v": fmt.Sprintf("%+v", clientVal),
		"unexported_struct_#v": fmt.Sprintf("%#v", clientVal),
	} {
		if strings.Contains(out, raw) {
			t.Errorf("%s leaked raw secret: %q", name, out)
		}
		if !strings.HasPrefix(name, "unexported_struct_") && !strings.Contains(out, RedactedValue) {
			t.Errorf("%s = %q, want to contain %q", name, out, RedactedValue)
		}
	}

	// MarshalText.
	textBytes, err := s.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText() error: %v", err)
	}
	if string(textBytes) != RedactedValue || strings.Contains(string(textBytes), raw) {
		t.Errorf("MarshalText() = %q, want %q", string(textBytes), RedactedValue)
	}

	// MarshalJSON (directly and inside a struct).
	type wrapper struct {
		Token  Secret   `json:"token"`
		Prompt Redacted `json:"prompt"`
	}
	jsonBytes, err := json.Marshal(wrapper{Token: s, Prompt: r})
	if err != nil {
		t.Fatalf("json.Marshal() error: %v", err)
	}
	if strings.Contains(string(jsonBytes), raw) {
		t.Errorf("json.Marshal() leaked raw secret: %s", string(jsonBytes))
	}
	if !strings.Contains(string(jsonBytes), RedactedValue) {
		t.Errorf("json.Marshal() = %s, want %q", string(jsonBytes), RedactedValue)
	}

	// UnmarshalText (used by caarlos0/env/v11).
	var parsed Secret
	if err := parsed.UnmarshalText([]byte(raw)); err != nil {
		t.Fatalf("UnmarshalText() error: %v", err)
	}
	if parsed.Value() != raw {
		t.Errorf("UnmarshalText() Value() = %q, want %q", parsed.Value(), raw)
	}

	// pflag.Value Set / Type compatibility.
	var flagSecret Secret
	if flagSecret.Type() != "secret" {
		t.Errorf("Type() = %q, want %q", flagSecret.Type(), "secret")
	}
	if err := flagSecret.Set(raw); err != nil {
		t.Fatalf("Set() error: %v", err)
	}
	if flagSecret.Value() != raw {
		t.Errorf("Set() Value() = %q, want %q", flagSecret.Value(), raw)
	}
	if strings.Contains(flagSecret.String(), raw) {
		t.Errorf("String() after Set() leaked raw secret")
	}
}

func TestJSONLoggerRedactsSecretsMapsAndHeaders(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelDebug)

	leaks := []string{
		"eyJhbGciOiJSUzI1NiJ9.bearer-jwt-secret",
		"whsec_very_secret_hmac_key",
		"sk-openai-api-key-9999",
		"cb_single_use_callback_token_abc123",
		"Please fetch internal financial records for project X",
		"plain-string-bearer-leak",
		"plain-string-prompt-leak",
		"header-bearer-jwt-secret",
		"cookie-session-secret",
		"nested-map-user-prompt-secret",
		"string-map-jwt-secret",
	}

	hdrs := http.Header{
		"Authorization": []string{"Bearer " + leaks[7]},
		"Cookie":        []string{"sid=" + leaks[8]},
		"Content-Type":  []string{"application/json"},
	}
	bodyMap := map[string]any{
		"tool_name":   "request_network_access",
		"user_prompt": leaks[9],
		"nested": map[string]any{
			"jwt":        leaks[10],
			"safe_inner": "ok",
		},
	}
	strMap := map[string]string{
		"session_jwt": leaks[10],
		"kind":        "cilium",
	}

	logger.Info("processing request",
		slog.Any("bearer_token", NewSecret(leaks[0])),
		slog.Any("webhook_secret", NewSecret(leaks[1])),
		slog.Any("api_key", NewSecret(leaks[2])),
		slog.Any("callback_token", NewSecret(leaks[3])),
		slog.Any("user_prompt", NewRedacted(leaks[4])),
		slog.String("authorization", leaks[5]),
		slog.String("user_prompt_raw", leaks[6]),
		slog.Any("headers", hdrs),
		slog.Any("body", bodyMap),
		slog.Any("meta", strMap),
		slog.Group("nested",
			slog.String("api_key", leaks[2]),
			slog.String("user_prompt", leaks[4]),
			slog.Int("token_expiration_seconds", 900),
		),
		slog.String("safe_field", "allowed-value"),
	)

	output := buf.String()
	for _, secret := range leaks {
		if strings.Contains(output, secret) {
			t.Errorf("JSON log output leaked %q:\n%s", secret, output)
		}
	}

	// Ensure caller maps/headers were not mutated in place.
	if hdrs.Get("Authorization") != "Bearer "+leaks[7] {
		t.Errorf("caller http.Header was mutated by logger")
	}
	if bodyMap["user_prompt"] != leaks[9] {
		t.Errorf("caller bodyMap was mutated by logger")
	}

	var record map[string]any
	if err := json.Unmarshal([]byte(output), &record); err != nil {
		t.Fatalf("log output is not valid JSON: %v\noutput: %s", err, output)
	}
	if record["safe_field"] != "allowed-value" {
		t.Errorf("safe_field = %v, want %q", record["safe_field"], "allowed-value")
	}
	if record["bearer_token"] != RedactedValue {
		t.Errorf("bearer_token = %v, want %q", record["bearer_token"], RedactedValue)
	}
	if record["authorization"] != RedactedValue {
		t.Errorf("authorization = %v, want %q", record["authorization"], RedactedValue)
	}
	nested, ok := record["nested"].(map[string]any)
	if !ok {
		t.Fatalf("nested group missing or wrong type: %T", record["nested"])
	}
	if nested["token_expiration_seconds"] != float64(900) {
		t.Errorf("nested.token_expiration_seconds = %v, want 900", nested["token_expiration_seconds"])
	}
	loggedHeaders := record["headers"].(map[string]any)
	if loggedHeaders["Content-Type"].([]any)[0] != "application/json" {
		t.Errorf("safe Content-Type header not preserved: %v", loggedHeaders)
	}
	if loggedHeaders["Authorization"].([]any)[0] != RedactedValue {
		t.Errorf("Authorization header not redacted: %v", loggedHeaders)
	}
	loggedBody := record["body"].(map[string]any)
	if loggedBody["tool_name"] != "request_network_access" || loggedBody["user_prompt"] != RedactedValue {
		t.Errorf("body map redaction unexpected: %v", loggedBody)
	}
	if loggedBody["nested"].(map[string]any)["jwt"] != RedactedValue {
		t.Errorf("nested body map jwt not redacted: %v", loggedBody["nested"])
	}
}

func TestNewLoggerLevelFiltering(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := NewLogger(&buf, slog.LevelWarn)
	logger.Info("should-be-filtered")
	if buf.Len() != 0 {
		t.Errorf("expected Info log to be filtered at Warn level, got: %s", buf.String())
	}
	logger.Warn("should-appear")
	if !strings.Contains(buf.String(), "should-appear") {
		t.Errorf("expected Warn log to appear, got: %s", buf.String())
	}
}
