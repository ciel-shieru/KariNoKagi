package config

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"karinokagi.jjgadgets.tech/internal/logging"
)

func TestPhase3ConfigDefaultsFlagsAndLogValue(t *testing.T) {
	t.Parallel()

	cfg, err := LoadWithEnv(nil, baseValidEnv())
	if err != nil {
		t.Fatalf("LoadWithEnv(defaults): %v", err)
	}
	if cfg.PromptTrustMinForAutoAllow != PromptTrustMinUnverified {
		t.Errorf("default PromptTrustMinForAutoAllow = %q, want %q", cfg.PromptTrustMinForAutoAllow, PromptTrustMinUnverified)
	}
	if len(cfg.RequireHumanFQDNPatterns) != 0 || len(cfg.RequireHumanPorts) != 0 {
		t.Errorf("expected empty default RequireHuman* slices, got %v / %v", cfg.RequireHumanFQDNPatterns, cfg.RequireHumanPorts)
	}
	if cfg.RequireHumanPodDestinations {
		t.Errorf("default RequireHumanPodDestinations = true, want false")
	}
	if cfg.LLMAllowInsecureHTTP {
		t.Errorf("default LLMAllowInsecureHTTP = true, want false")
	}

	// Env parsing + sort/compact deduplication of REQUIRE_HUMAN_PORTS.
	env := baseValidEnv()
	env["PROMPT_TRUST_MIN_FOR_AUTO_ALLOW"] = "verified"
	env["REQUIRE_HUMAN_FQDN_PATTERNS"] = " *.payments.example , admin.example.com "
	env["REQUIRE_HUMAN_PORTS"] = "443,22,443,5432"
	env["REQUIRE_HUMAN_POD_DESTINATIONS"] = "true"
	env["LLM_ALLOW_INSECURE_HTTP"] = "true"
	env["LLM_BASE_URL"] = "http://vllm.local:8000/v1"

	cfgEnv, err := LoadWithEnv(nil, env)
	if err != nil {
		t.Fatalf("LoadWithEnv(phase3 env): %v", err)
	}
	if cfgEnv.PromptTrustMinForAutoAllow != PromptTrustMinVerified {
		t.Errorf("PromptTrustMinForAutoAllow = %q, want verified", cfgEnv.PromptTrustMinForAutoAllow)
	}
	if !slices.Equal(cfgEnv.RequireHumanFQDNPatterns, []string{"*.payments.example", "admin.example.com"}) {
		t.Errorf("RequireHumanFQDNPatterns = %v", cfgEnv.RequireHumanFQDNPatterns)
	}
	if !slices.Equal(cfgEnv.RequireHumanPorts, []int32{22, 443, 5432}) {
		t.Errorf("RequireHumanPorts = %v, want [22 443 5432]", cfgEnv.RequireHumanPorts)
	}
	if !cfgEnv.RequireHumanPodDestinations || !cfgEnv.LLMAllowInsecureHTTP {
		t.Errorf("bool fields not parsed: pod=%v insecure=%v", cfgEnv.RequireHumanPodDestinations, cfgEnv.LLMAllowInsecureHTTP)
	}

	// Verify LogValue emits all 5 non-secret fields.
	var buf bytes.Buffer
	logger := logging.NewLogger(&buf, slog.LevelInfo)
	logger.Info("cfg", slog.Any("config", cfgEnv))
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("unmarshal log: %v", err)
	}
	m := rec["config"].(map[string]any)
	for _, key := range []string{
		"prompt_trust_min_for_auto_allow",
		"require_human_fqdn_patterns",
		"require_human_ports",
		"require_human_pod_destinations",
		"llm_allow_insecure_http",
	} {
		if _, ok := m[key]; !ok {
			t.Errorf("Config.LogValue missing key %q", key)
		}
	}

	// Flag overrides env.
	cfgFlag, err := LoadWithEnv([]string{
		"--prompt-trust-min-for-auto-allow=unverified",
		"--require-human-fqdn-patterns=*",
		"--require-human-ports=8443,443",
		"--require-human-pod-destinations=false",
		"--llm-allow-insecure-http=false",
		"--llm-base-url=https://llm.example/v1",
	}, env)
	if err != nil {
		t.Fatalf("LoadWithEnv(phase3 flags): %v", err)
	}
	if cfgFlag.PromptTrustMinForAutoAllow != PromptTrustMinUnverified {
		t.Errorf("flag PromptTrustMinForAutoAllow = %q", cfgFlag.PromptTrustMinForAutoAllow)
	}
	if !slices.Equal(cfgFlag.RequireHumanFQDNPatterns, []string{"*"}) {
		t.Errorf("flag RequireHumanFQDNPatterns = %v", cfgFlag.RequireHumanFQDNPatterns)
	}
	if !slices.Equal(cfgFlag.RequireHumanPorts, []int32{443, 8443}) {
		t.Errorf("flag RequireHumanPorts = %v", cfgFlag.RequireHumanPorts)
	}
	if cfgFlag.RequireHumanPodDestinations || cfgFlag.LLMAllowInsecureHTTP {
		t.Errorf("flag booleans not applied")
	}
}

func TestPhase3ValidationAndEffectiveHelpers(t *testing.T) {
	t.Parallel()

	// EffectivePromptTrustMinForAutoAllow fails closed to verified.
	var nilCfg *Config
	if got := nilCfg.EffectivePromptTrustMinForAutoAllow(); got != PromptTrustMinVerified {
		t.Errorf("nil config EffectivePromptTrustMinForAutoAllow = %q, want verified", got)
	}
	for _, raw := range []PromptTrustMin{"", "missing", "Verified", "bogus", PromptTrustMinVerified} {
		c := &Config{PromptTrustMinForAutoAllow: raw}
		if got := c.EffectivePromptTrustMinForAutoAllow(); got != PromptTrustMinVerified {
			t.Errorf("EffectivePromptTrustMinForAutoAllow(%q) = %q, want verified", raw, got)
		}
	}
	if got := (&Config{PromptTrustMinForAutoAllow: PromptTrustMinUnverified}).EffectivePromptTrustMinForAutoAllow(); got != PromptTrustMinUnverified {
		t.Errorf("EffectivePromptTrustMinForAutoAllow(unverified) = %q, want unverified", got)
	}

	// Empty value rejected via explicit pflag or direct Config.Validate().
	if _, err := LoadWithEnv([]string{"--prompt-trust-min-for-auto-allow="}, baseValidEnv()); err == nil || !strings.Contains(err.Error(), "PROMPT_TRUST_MIN_FOR_AUTO_ALLOW") {
		t.Errorf("empty flag err = %v, want PROMPT_TRUST_MIN_FOR_AUTO_ALLOW error", err)
	}
	emptyCfg := DefaultConfig()
	emptyCfg.AuthorizedSubjectsRaw = []string{"ns:sa"}
	emptyCfg.PromptTrustMinForAutoAllow = ""
	if err := emptyCfg.Validate(); err == nil || !strings.Contains(err.Error(), "PROMPT_TRUST_MIN_FOR_AUTO_ALLOW") {
		t.Errorf("empty Validate() err = %v, want PROMPT_TRUST_MIN_FOR_AUTO_ALLOW error", err)
	}

	failCases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"missing prompt trust min", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "PROMPT_TRUST_MIN_FOR_AUTO_ALLOW": "missing"}, "PROMPT_TRUST_MIN_FOR_AUTO_ALLOW"},
		{"uppercase prompt trust min", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "PROMPT_TRUST_MIN_FOR_AUTO_ALLOW": "Verified"}, "PROMPT_TRUST_MIN_FOR_AUTO_ALLOW"},
		{"invalid fqdn glob", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "REQUIRE_HUMAN_FQDN_PATTERNS": "[bad"}, "REQUIRE_HUMAN_FQDN_PATTERNS"},
		{"empty label fqdn pattern", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "REQUIRE_HUMAN_FQDN_PATTERNS": "a..b"}, "REQUIRE_HUMAN_FQDN_PATTERNS"},
		{"port zero", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "REQUIRE_HUMAN_PORTS": "0"}, "REQUIRE_HUMAN_PORTS"},
		{"port negative", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "REQUIRE_HUMAN_PORTS": "-1"}, "REQUIRE_HUMAN_PORTS"},
		{"port too high", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "REQUIRE_HUMAN_PORTS": "65536"}, "REQUIRE_HUMAN_PORTS"},
		{"http LLM_BASE_URL rejected by default in llm mode", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "REVIEW_MODE": "llm", "LLM_BASE_URL": "http://llm.local/v1", "LLM_MODEL": "m", "WEBHOOK_URL": "https://hooks.example/k"}, "https://"},
		{"http LLM_BASE_URL rejected by default in alert mode", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "LLM_BASE_URL": "http://llm.local/v1"}, "https://"},
		{"ftp LLM_BASE_URL rejected even with insecure http", map[string]string{"AUTHORIZED_SUBJECTS": "ns:sa", "LLM_BASE_URL": "ftp://llm.local/v1", "LLM_ALLOW_INSECURE_HTTP": "true"}, "LLM_BASE_URL"},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := LoadWithEnv(nil, tc.env)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadWithEnv err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestPhase3FQDNRequireHumanAndHelpers(t *testing.T) {
	t.Parallel()

	// Bare "*" and "**" escalate ALL FQDNs, unlike FQDNPatternsOverlap.
	if FQDNPatternsOverlap("api.example.com", "*") {
		t.Error("FQDNPatternsOverlap must keep bare '*' false for concrete host")
	}
	if !MatchesRequireHumanFQDNPattern("api.example.com", "*") {
		t.Error("MatchesRequireHumanFQDNPattern must match concrete host on '*'")
	}
	if !MatchesRequireHumanFQDNPattern("*.example.com", "**") {
		t.Error("MatchesRequireHumanFQDNPattern must match wildcard host on '**'")
	}
	if !MatchesRequireHumanFQDNPattern("API.EXAMPLE.COM.", "api.example.com") {
		t.Error("expected case-insensitive trailing-dot match")
	}
	if !MatchesRequireHumanFQDNPattern("api.example.com", "[bad") {
		t.Error("malformed pattern must fail closed to true")
	}
	if MatchesRequireHumanFQDNPattern("api.example.com", "") {
		t.Error("empty pattern must return false")
	}

	cfg := &Config{
		RequireHumanFQDNPatterns: []string{"*.payments.example"},
		RequireHumanPorts:        []int32{22, 5432},
	}
	if !cfg.RequiresHumanForFQDN("api.payments.example") || cfg.RequiresHumanForFQDN("docs.example") {
		t.Errorf("RequiresHumanForFQDN mismatch")
	}
	if !cfg.RequiresHumanForPort(22) || cfg.RequiresHumanForPort(443) {
		t.Errorf("RequiresHumanForPort mismatch")
	}
}

func TestPhase3PostureFileRegularAndBounded(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	// Exact 64 KiB regular file succeeds.
	exactPath := filepath.Join(dir, "exact.txt")
	exactData := bytes.Repeat([]byte("a"), maxLLMSecurityPostureBytes)
	if err := os.WriteFile(exactPath, exactData, 0o600); err != nil {
		t.Fatalf("write exact: %v", err)
	}
	if got, err := (&Config{LLMSecurityPostureFile: exactPath}).ResolveLLMSecurityPosture(); err != nil || len(got) != maxLLMSecurityPostureBytes {
		t.Errorf("exact 64KiB posture failed: len=%d err=%v", len(got), err)
	}

	// Oversized file (> 64 KiB) fails closed without echoing contents.
	const sentinel = "OVERSIZED_POSTURE_SENTINEL_123"
	overPath := filepath.Join(dir, "over.txt")
	overData := append([]byte(sentinel), bytes.Repeat([]byte("b"), maxLLMSecurityPostureBytes)...)
	if err := os.WriteFile(overPath, overData, 0o600); err != nil {
		t.Fatalf("write over: %v", err)
	}
	if _, err := (&Config{LLMSecurityPostureFile: overPath}).ResolveLLMSecurityPosture(); err == nil || strings.Contains(err.Error(), sentinel) || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Errorf("oversized posture err = %v, want static size error without sentinel", err)
	}

	// Directory (non-regular) rejected.
	if _, err := (&Config{LLMSecurityPostureFile: dir}).ResolveLLMSecurityPosture(); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("directory posture err = %v, want regular file error", err)
	}

	// FIFO (non-regular) rejected without blocking.
	fifoPath := filepath.Join(dir, "posture.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err == nil {
		if _, err := (&Config{LLMSecurityPostureFile: fifoPath}).ResolveLLMSecurityPosture(); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("fifo posture err = %v, want regular file error", err)
		}
	}
}
