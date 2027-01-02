package config

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"karinokagi.jjgadgets.tech/internal/logging"
)

func baseValidEnv() map[string]string {
	return map[string]string{
		"AUTHORIZED_SUBJECTS": "openclaw:openclaw,paca-sandbox:default",
	}
}

func TestDomainHelpers(t *testing.T) {
	t.Parallel()

	if got := LabelKey("", LabelPodIDSuffix); got != "karinokagi.jjgadgets.tech/pod-id" {
		t.Errorf("LabelKey default = %q", got)
	}
	if got := LabelKey("custom.example.org", LabelEnrolledSuffix); got != "custom.example.org/enrolled" {
		t.Errorf("LabelKey custom = %q", got)
	}
	if got := AnnotationKey("custom.example.org", AnnotationContainersSuffix); got != "custom.example.org/containers" {
		t.Errorf("AnnotationKey custom = %q", got)
	}

	all := AllDomainLabelKeys("new.example.org", []string{"karinokagi.jjgadgets.tech", "new.example.org", "", "old.example.org"}, LabelPodIDSuffix)
	want := []string{
		"new.example.org/pod-id",
		"karinokagi.jjgadgets.tech/pod-id",
		"old.example.org/pod-id",
	}
	if !slices.Equal(all, want) {
		t.Errorf("AllDomainLabelKeys = %v, want %v", all, want)
	}

	managed := ManagedByLabels()
	if managed[ManagedByLabelKey] != ManagedByLabelValue {
		t.Errorf("ManagedByLabels = %v, want %s=%s", managed, ManagedByLabelKey, ManagedByLabelValue)
	}
}

func TestLoadDefaultsAndEnvParsing(t *testing.T) {
	t.Parallel()

	cfg, err := LoadWithEnv(nil, baseValidEnv())
	if err != nil {
		t.Fatalf("LoadWithEnv(valid defaults) error: %v", err)
	}

	if cfg.DomainPrefix != DefaultDomainPrefix {
		t.Errorf("DomainPrefix = %q, want %q", cfg.DomainPrefix, DefaultDomainPrefix)
	}
	if cfg.PeerTokenPath != "/var/run/secrets/karinokagi/peer/token" {
		t.Errorf("PeerTokenPath = %q", cfg.PeerTokenPath)
	}
	if !cfg.PeerTLSRequireMLDSA87 {
		t.Errorf("PeerTLSRequireMLDSA87 = %v, want default true (CNSA 2.0 fail-closed baseline)", cfg.PeerTLSRequireMLDSA87)
	}
	if cfg.NetworkPolicyKind != PolicyKindCilium {
		t.Errorf("NetworkPolicyKind = %q, want %q", cfg.NetworkPolicyKind, PolicyKindCilium)
	}
	if cfg.CiliumDNSRuleMode != CiliumDNSRuleWildcard {
		t.Errorf("CiliumDNSRuleMode = %q, want %q", cfg.CiliumDNSRuleMode, CiliumDNSRuleWildcard)
	}
	if cfg.CNPAPIVersion != CNPAPIVersionV1Beta1 {
		t.Errorf("CNPAPIVersion = %q, want %q", cfg.CNPAPIVersion, CNPAPIVersionV1Beta1)
	}
	if cfg.CNPTier != "Admin" || cfg.CNPPriority != 100 {
		t.Errorf("CNP tier/priority = %q/%d, want Admin/100", cfg.CNPTier, cfg.CNPPriority)
	}
	if cfg.ValidityMode != ValidityModeTTL {
		t.Errorf("ValidityMode = %q, want %q", cfg.ValidityMode, ValidityModeTTL)
	}
	if cfg.DefaultGrantTTL != 15*time.Minute || cfg.MaxGrantTTL != time.Hour {
		t.Errorf("grant TTLs = %v / %v, want 15m / 1h", cfg.DefaultGrantTTL, cfg.MaxGrantTTL)
	}
	if cfg.AuditRetention != 24*time.Hour {
		t.Errorf("AuditRetention = %v, want 24h", cfg.AuditRetention)
	}
	if cfg.ReviewMode != ReviewModeAlert || cfg.ReviewTimeout != 5*time.Minute {
		t.Errorf("Review = %q / %v, want alert / 5m", cfg.ReviewMode, cfg.ReviewTimeout)
	}
	if cfg.TokenExpirationSeconds != 900 {
		t.Errorf("TokenExpirationSeconds = %d, want 900", cfg.TokenExpirationSeconds)
	}
	if cfg.AttestationTTL != 15*time.Second {
		t.Errorf("AttestationTTL = %v, want 15s", cfg.AttestationTTL)
	}

	// AuthorizedSubjects parsed into structured (namespace, serviceAccount) pairs.
	wantSubjects := []AuthorizedSubject{
		{Namespace: "openclaw", ServiceAccount: "openclaw"},
		{Namespace: "paca-sandbox", ServiceAccount: "default"},
	}
	if !slices.Equal(cfg.AuthorizedSubjects, wantSubjects) {
		t.Errorf("AuthorizedSubjects = %+v, want %+v", cfg.AuthorizedSubjects, wantSubjects)
	}
	if !cfg.IsAuthorizedSubject("openclaw", "openclaw") || cfg.IsAuthorizedSubject("openclaw", "default") {
		t.Errorf("IsAuthorizedSubject check failed")
	}

	// Default BLOCKED_CIDRS must NOT contain literal 0.0.0.0/0, ::/0, or CGNAT 100.64.0.0/10,
	// and MUST contain RFC1918, metadata, loopback, multicast, ULA, IPv4-mapped IPv6, and NAT64.
	for _, mustNotHave := range []string{"0.0.0.0/0", "::/0", "100.64.0.0/10"} {
		if slices.Contains(cfg.BlockedCIDRs, mustNotHave) {
			t.Errorf("default BLOCKED_CIDRS must NOT contain %q", mustNotHave)
		}
	}
	for _, mustHave := range []string{
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"169.254.0.0/16", "fe80::/10",
		"127.0.0.0/8", "0.0.0.0/8", "::1/128", "224.0.0.0/4", "ff00::/8",
		"fc00::/7", "::ffff:0:0/96", "64:ff9b::/96",
	} {
		if !slices.Contains(cfg.BlockedCIDRs, mustHave) {
			t.Errorf("default BLOCKED_CIDRS missing %q", mustHave)
		}
	}

	// Default BLOCKED_FQDN_PATTERNS per PLAN.md §6.2.
	for _, pat := range []string{"*", "localhost", "*.localhost", "cluster.local", "*.cluster.local", "*.internal"} {
		if !slices.Contains(cfg.BlockedFQDNPatterns, pat) {
			t.Errorf("default BLOCKED_FQDN_PATTERNS missing %q", pat)
		}
	}

	// Default BLOCKED_TARGET_NAMESPACES includes kube-system and POD_NAMESPACE.
	effNS := cfg.EffectiveBlockedTargetNamespaces()
	if !slices.Contains(effNS, "kube-system") || !slices.Contains(effNS, cfg.PodNamespace) {
		t.Errorf("EffectiveBlockedTargetNamespaces = %v, want kube-system and %q", effNS, cfg.PodNamespace)
	}

	// Default 5 DENY_REASON_PRESETS per PLAN.md §8.1 (with intact internal semicolons!).
	if len(cfg.DenyReasonPresets) != 5 {
		t.Fatalf("len(DenyReasonPresets) = %d, want 5: %v", len(cfg.DenyReasonPresets), cfg.DenyReasonPresets)
	}
	if !strings.Contains(cfg.DenyReasonPresets[1], "; split and retry individually") {
		t.Errorf("DenyReasonPresets[1] corrupted: %q", cfg.DenyReasonPresets[1])
	}
}

func TestIsCIDRBlockedGuardrails(t *testing.T) {
	t.Parallel()

	cfg, err := LoadWithEnv(nil, baseValidEnv())
	if err != nil {
		t.Fatalf("LoadWithEnv error: %v", err)
	}

	mustBlock := []string{
		"0.0.0.0/0",
		"0.0.0.0/1",
		"128.0.0.0/1",
		"::/0",
		"::/1",
		"8000::/1",
		"10.0.0.1/32",
		"172.16.5.0/24",
		"192.168.1.10/32",
		"169.254.169.254/32",
		"::ffff:169.254.169.254/128",
		"::ffff:10.0.0.1/128",
		"64:ff9b::a9fe:a9fe/128",
		"127.0.0.1/32",
		"0.0.0.0/8",
		"::1/128",
		"fe80::1/128",
		"224.0.0.1/32",
		"ff02::1/128",
		"fd12:3456::1/128",
	}
	for _, raw := range mustBlock {
		pfx := netip.MustParsePrefix(raw)
		blocked, reason := cfg.IsCIDRBlocked(pfx)
		if !blocked || reason == "" {
			t.Errorf("IsCIDRBlocked(%s) = (%v, %q), want blocked=true with reason", raw, blocked, reason)
		}
	}

	// Zero/invalid prefix must fail closed.
	if blocked, _ := cfg.IsCIDRBlocked(netip.Prefix{}); !blocked {
		t.Errorf("IsCIDRBlocked(invalid) = false, want true")
	}

	// CGNAT (100.64.0.0/10) and public unicast destinations MUST NOT be blocked by default.
	mustAllow := []string{
		"100.64.0.1/32",
		"100.64.0.0/10",
		"1.1.1.1/32",
		"2606:4700:4700::1111/128",
	}
	for _, raw := range mustAllow {
		pfx := netip.MustParsePrefix(raw)
		blocked, reason := cfg.IsCIDRBlocked(pfx)
		if blocked {
			t.Errorf("IsCIDRBlocked(%s) = (true, %q), want blocked=false", raw, reason)
		}
	}

	// Explicit operator lockdown via BLOCKED_CIDRS="0.0.0.0/0" blocks all IPv4 including public & IPv4-mapped IPv6.
	envLockdown := baseValidEnv()
	envLockdown["BLOCKED_CIDRS"] = "0.0.0.0/0"
	cfgLockdown, err := LoadWithEnv(nil, envLockdown)
	if err != nil {
		t.Fatalf("LoadWithEnv lockdown error: %v", err)
	}
	for _, raw := range []string{"1.1.1.1/32", "100.64.0.1/32", "::ffff:1.1.1.1/128"} {
		if blocked, _ := cfgLockdown.IsCIDRBlocked(netip.MustParsePrefix(raw)); !blocked {
			t.Errorf("lockdown IsCIDRBlocked(%s) = false, want true", raw)
		}
	}
}

func TestPflagOverridesEnv(t *testing.T) {
	t.Parallel()

	env := baseValidEnv()
	env["NETWORK_POLICY_KIND"] = "kubernetes"
	env["VALIDITY_MODE"] = "ttl"
	env["DEFAULT_GRANT_TTL"] = "10m"
	env["MAX_GRANT_TTL"] = "30m"
	env["LOG_LEVEL"] = "warn"

	args := []string{
		"--network-policy-kind=kube-network-policies",
		"--cnp-api-version=v1alpha2",
		"--validity-mode=turn",
		"--default-grant-ttl=20m",
		"--max-grant-ttl=2h",
		"--log-level=debug",
		"--token-expiration-seconds=1800",
		"--peer-token-path=/custom/peer/token",
	}

	cfg, err := LoadWithEnv(args, env)
	if err != nil {
		t.Fatalf("LoadWithEnv with flags error: %v", err)
	}
	if cfg.NetworkPolicyKind != PolicyKindKubeNetworkPolicies {
		t.Errorf("NetworkPolicyKind = %q, want %q", cfg.NetworkPolicyKind, PolicyKindKubeNetworkPolicies)
	}
	if cfg.CNPAPIVersion != CNPAPIVersionV1Alpha2 {
		t.Errorf("CNPAPIVersion = %q, want %q", cfg.CNPAPIVersion, CNPAPIVersionV1Alpha2)
	}
	if cfg.ValidityMode != ValidityModeTurn {
		t.Errorf("ValidityMode = %q, want %q", cfg.ValidityMode, ValidityModeTurn)
	}
	if cfg.DefaultGrantTTL != 20*time.Minute || cfg.MaxGrantTTL != 2*time.Hour {
		t.Errorf("grant TTLs = %v / %v, want 20m / 2h", cfg.DefaultGrantTTL, cfg.MaxGrantTTL)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want debug", cfg.LogLevel)
	}
	if cfg.TokenExpirationSeconds != 1800 {
		t.Errorf("TokenExpirationSeconds = %d, want 1800", cfg.TokenExpirationSeconds)
	}
	if cfg.PeerTokenPath != "/custom/peer/token" {
		t.Errorf("PeerTokenPath = %q, want /custom/peer/token", cfg.PeerTokenPath)
	}
}

// TestPeerTLSRequireMLDSA87EnvAndFlag covers the ADR 0013 safeguard flag:
// default true (CNSA 2.0), env-first override, pflag override, and fail-closed
// parsing of invalid values.
func TestPeerTLSRequireMLDSA87EnvAndFlag(t *testing.T) {
	t.Parallel()

	// Default: true.
	cfg, err := LoadWithEnv(nil, baseValidEnv())
	if err != nil {
		t.Fatalf("LoadWithEnv(defaults) error: %v", err)
	}
	if !cfg.PeerTLSRequireMLDSA87 {
		t.Errorf("default PeerTLSRequireMLDSA87 = %v, want true", cfg.PeerTLSRequireMLDSA87)
	}

	// Env override: false.
	env := baseValidEnv()
	env["PEER_TLS_REQUIRE_MLDASA87"] = "false"
	cfg, err = LoadWithEnv(nil, env)
	if err != nil {
		t.Fatalf("LoadWithEnv(env=false) error: %v", err)
	}
	if cfg.PeerTLSRequireMLDSA87 {
		t.Errorf("env PEER_TLS_REQUIRE_MLDASA87=false not honored: %v", cfg.PeerTLSRequireMLDSA87)
	}

	// Env override: true (explicit).
	env["PEER_TLS_REQUIRE_MLDASA87"] = "true"
	cfg, err = LoadWithEnv(nil, env)
	if err != nil {
		t.Fatalf("LoadWithEnv(env=true) error: %v", err)
	}
	if !cfg.PeerTLSRequireMLDSA87 {
		t.Errorf("env PEER_TLS_REQUIRE_MLDASA87=true not honored: %v", cfg.PeerTLSRequireMLDSA87)
	}

	// Flag overrides env (pflag applied after env parse), consistent with all
	// other flags.
	cfg, err = LoadWithEnv([]string{"--peer-tls-require-mldsa87=false"}, env)
	if err != nil {
		t.Fatalf("LoadWithEnv(flag=false) error: %v", err)
	}
	if cfg.PeerTLSRequireMLDSA87 {
		t.Errorf("flag --peer-tls-require-mldsa87=false did not override env: %v", cfg.PeerTLSRequireMLDSA87)
	}

	// Invalid env value fails closed at parse time.
	env["PEER_TLS_REQUIRE_MLDASA87"] = "maybe"
	if _, err := LoadWithEnv(nil, env); err == nil {
		t.Fatal("expected invalid PEER_TLS_REQUIRE_MLDASA87 value to fail closed")
	}
}

func TestDenyReasonPresetsParsing(t *testing.T) {
	t.Parallel()

	// JSON list form preserves internal semicolons.
	envJSON := baseValidEnv()
	envJSON["DENY_REASON_PRESETS"] = `["Reason A; keep semicolon","Reason B"]`
	cfgJSON, err := LoadWithEnv(nil, envJSON)
	if err != nil {
		t.Fatalf("JSON presets error: %v", err)
	}
	if !slices.Equal(cfgJSON.DenyReasonPresets, []string{"Reason A; keep semicolon", "Reason B"}) {
		t.Errorf("JSON presets = %v", cfgJSON.DenyReasonPresets)
	}

	// Semicolon list form.
	envSemi := baseValidEnv()
	envSemi["DENY_REASON_PRESETS"] = "Alpha; Beta ; Gamma"
	cfgSemi, err := LoadWithEnv(nil, envSemi)
	if err != nil {
		t.Fatalf("semicolon presets error: %v", err)
	}
	if !slices.Equal(cfgSemi.DenyReasonPresets, []string{"Alpha", "Beta", "Gamma"}) {
		t.Errorf("semicolon presets = %v", cfgSemi.DenyReasonPresets)
	}

	// Malformed JSON fails closed.
	envBad := baseValidEnv()
	envBad["DENY_REASON_PRESETS"] = `["unclosed`
	if _, err := LoadWithEnv(nil, envBad); err == nil {
		t.Errorf("expected error for malformed JSON DENY_REASON_PRESETS")
	}
}

func TestPostureFileValidation(t *testing.T) {
	t.Parallel()

	// Missing posture file fails closed at startup Validate().
	envMissing := baseValidEnv()
	envMissing["LLM_SECURITY_POSTURE_FILE"] = filepath.Join(t.TempDir(), "does-not-exist.txt")
	if _, err := LoadWithEnv(nil, envMissing); err == nil {
		t.Fatalf("expected error for missing LLM_SECURITY_POSTURE_FILE")
	}

	// Readable posture file succeeds and resolves cleanly.
	posturePath := filepath.Join(t.TempDir(), "posture.txt")
	if err := os.WriteFile(posturePath, []byte("  deny all non-allowlisted domains  \n"), 0o600); err != nil {
		t.Fatalf("write posture file: %v", err)
	}
	envOK := baseValidEnv()
	envOK["LLM_SECURITY_POSTURE_FILE"] = posturePath
	cfg, err := LoadWithEnv(nil, envOK)
	if err != nil {
		t.Fatalf("LoadWithEnv valid posture file error: %v", err)
	}
	got, err := cfg.ResolveLLMSecurityPosture()
	if err != nil || got != "deny all non-allowlisted domains" {
		t.Errorf("ResolveLLMSecurityPosture() = (%q, %v)", got, err)
	}
}

func TestValidationFailClosed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "empty authorized subjects",
			env:  map[string]string{},
			want: "AUTHORIZED_SUBJECTS",
		},
		{
			name: "malformed authorized subject missing colon",
			env:  map[string]string{"AUTHORIZED_SUBJECTS": "openclaw"},
			want: "AUTHORIZED_SUBJECTS",
		},
		{
			name: "malformed authorized subject wildcard",
			env:  map[string]string{"AUTHORIZED_SUBJECTS": "*:default"},
			want: "AUTHORIZED_SUBJECTS",
		},
		{
			name: "invalid DNS-1123 domain prefix",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"DOMAIN_PREFIX":       "Invalid_Domain!",
			},
			want: "DOMAIN_PREFIX",
		},
		{
			name: "invalid DNS-1123 legacy domain prefix",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS":    "ns:sa",
				"LEGACY_DOMAIN_PREFIXES": "valid.example.com,BAD_LEGACY",
			},
			want: "LEGACY_DOMAIN_PREFIXES",
		},
		{
			name: "empty peer token path",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"PEER_TOKEN_PATH":     "   ",
			},
			want: "PEER_TOKEN_PATH",
		},
		{
			name: "default grant TTL exceeds max grant TTL",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"DEFAULT_GRANT_TTL":   "2h",
				"MAX_GRANT_TTL":       "1h",
			},
			want: "DEFAULT_GRANT_TTL",
		},
		{
			name: "token expiration below 600",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS":      "ns:sa",
				"TOKEN_EXPIRATION_SECONDS": "599",
			},
			want: "TOKEN_EXPIRATION_SECONDS",
		},
		{
			name: "token expiration above 3600",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS":      "ns:sa",
				"TOKEN_EXPIRATION_SECONDS": "3601",
			},
			want: "TOKEN_EXPIRATION_SECONDS",
		},
		{
			name: "invalid network policy kind",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"NETWORK_POLICY_KIND": "calico",
			},
			want: "NETWORK_POLICY_KIND",
		},
		{
			name: "invalid cilium dns rule mode",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS":  "ns:sa",
				"CILIUM_DNS_RULE_MODE": "allow-all",
			},
			want: "CILIUM_DNS_RULE_MODE",
		},
		{
			name: "invalid cnp api version",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"CNP_API_VERSION":     "v1",
			},
			want: "CNP_API_VERSION",
		},
		{
			name: "invalid validity mode",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"VALIDITY_MODE":       "forever",
			},
			want: "VALIDITY_MODE",
		},
		{
			name: "invalid review mode",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"REVIEW_MODE":         "auto-approve",
			},
			want: "REVIEW_MODE",
		},
		{
			name: "invalid llm api mode",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"LLM_API_MODE":        "anthropic",
			},
			want: "LLM_API_MODE",
		},
		{
			name: "llm error fallback allow forbidden",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"LLM_ERROR_FALLBACK":  "allow",
			},
			want: "LLM_ERROR_FALLBACK",
		},
		{
			name: "llm review mode requires base url and model",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"REVIEW_MODE":         "llm",
			},
			want: "LLM_BASE_URL",
		},
		{
			name: "invalid blocked CIDR",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"BLOCKED_CIDRS":       "not-a-cidr",
			},
			want: "BLOCKED_CIDRS",
		},
		{
			name: "invalid log level",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"LOG_LEVEL":           "trace",
			},
			want: "LOG_LEVEL",
		},
		{
			name: "ntfy enabled without PUBLIC_BASE_URL fails closed",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"NTFY_URL":            "https://ntfy.example.org",
				"NTFY_TOPIC":          "karinokagi",
			},
			want: "PUBLIC_BASE_URL",
		},
		{
			name: "pushover enabled without PUBLIC_BASE_URL fails closed",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"PUSHOVER_API_TOKEN":  "po-tok",
				"PUSHOVER_USER_KEY":   "po-usr",
			},
			want: "PUBLIC_BASE_URL",
		},
		{
			name: "partial discord config without allowed users or roles fails closed",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"DISCORD_BOT_TOKEN":   "tok",
				"DISCORD_CHANNEL_ID":  "12345",
			},
			want: "DISCORD",
		},
		{
			name: "partial matrix config without allowed users fails closed",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS":   "ns:sa",
				"MATRIX_HOMESERVER_URL": "https://matrix.example.org",
				"MATRIX_ROOM_ID":        "!room:example.org",
				"MATRIX_ACCESS_TOKEN":   "syt_secret",
			},
			want: "MATRIX_ALLOWED_USERS",
		},
		{
			name: "partial telegram config without allowed user ids fails closed",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"TELEGRAM_BOT_TOKEN":  "123:abc",
				"TELEGRAM_CHAT_ID":    "-100123",
			},
			want: "TELEGRAM_ALLOWED_USER_IDS",
		},
		{
			name: "writable token file mode fails closed",
			env: map[string]string{
				"AUTHORIZED_SUBJECTS": "ns:sa",
				"TOKEN_FILE_MODE":     "438", // 0666
			},
			want: "TOKEN_FILE_MODE",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := LoadWithEnv(nil, tc.env)
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestConfigLogValueRedactsAllSecrets(t *testing.T) {
	t.Parallel()

	secrets := map[string]string{
		"LLM_API_KEY":         "sk-llm-secret-111",
		"WEBHOOK_SECRET":      "whsec-secret-222",
		"NTFY_TOKEN":          "tk-ntfy-secret-333",
		"NTFY_PASSWORD":       "pw-ntfy-secret-444",
		"MATRIX_ACCESS_TOKEN": "syt-matrix-secret-555",
		"DISCORD_BOT_TOKEN":   "mfa-discord-secret-666",
		"TELEGRAM_BOT_TOKEN":  "tg-telegram-secret-777",
		"PUSHOVER_API_TOKEN":  "po-api-secret-888",
		"PUSHOVER_USER_KEY":   "po-user-secret-999",
	}

	env := baseValidEnv()
	for k, v := range secrets {
		env[k] = v
	}
	env["PUBLIC_BASE_URL"] = "https://karinokagi.example.org"
	env["LLM_BASE_URL"] = "https://api.openai.com/v1"
	env["LLM_MODEL"] = "gpt-5"
	env["REVIEW_MODE"] = "llm"
	env["WEBHOOK_URL"] = "https://hooks.example.org/karinokagi"
	env["NTFY_URL"] = "https://ntfy.example.org"
	env["NTFY_TOPIC"] = "karinokagi"
	env["MATRIX_HOMESERVER_URL"] = "https://matrix.example.org"
	env["MATRIX_ROOM_ID"] = "!room:example.org"
	env["MATRIX_ALLOWED_USERS"] = "@admin:example.org"
	env["DISCORD_CHANNEL_ID"] = "123456"
	env["DISCORD_ALLOWED_USER_IDS"] = "987654"
	env["TELEGRAM_CHAT_ID"] = "-100123456"
	env["TELEGRAM_ALLOWED_USER_IDS"] = "42"

	cfg, err := LoadWithEnv(nil, env)
	if err != nil {
		t.Fatalf("LoadWithEnv error: %v", err)
	}
	if !cfg.HasHumanNotifier() {
		t.Errorf("HasHumanNotifier() = false, want true")
	}

	var buf bytes.Buffer
	logger := logging.NewLogger(&buf, slog.LevelDebug)
	logger.Info("loaded config", slog.Any("config", cfg))

	out := buf.String()
	for k, val := range secrets {
		if strings.Contains(out, val) {
			t.Errorf("Config.LogValue() leaked %s (%q) in logs:\n%s", k, val, out)
		}
	}

	var rec map[string]any
	if err := json.Unmarshal([]byte(out), &rec); err != nil {
		t.Fatalf("invalid JSON log output: %v", err)
	}
	cfgMap, ok := rec["config"].(map[string]any)
	if !ok {
		t.Fatalf("config group missing in log record: %v", rec)
	}
	if cfgMap["domain_prefix"] != DefaultDomainPrefix {
		t.Errorf("config.domain_prefix = %v, want %q", cfgMap["domain_prefix"], DefaultDomainPrefix)
	}
	if cfgMap["peer_token_path"] != "/var/run/secrets/karinokagi/peer/token" {
		t.Errorf("config.peer_token_path = %v", cfgMap["peer_token_path"])
	}
	if cfgMap["llm_api_key"] != logging.RedactedValue {
		t.Errorf("config.llm_api_key = %v, want %q", cfgMap["llm_api_key"], logging.RedactedValue)
	}
}

// PLAN.md Section 3.6 (Stage B) — human escalation availability and fallback
// contract at the configuration level. Cases marked [INTENDED-FAILURE] encode
// the requirement that REVIEW_MODE=llm cannot expose the ask-human action
// without a configured human notifier; today Validate() does not check this
// (only the composition root rejects REVIEW_MODE=alert without a notifier).
// [REGRESSION] cases pass today and must keep passing.
func TestLLMEscalationAvailabilityContract(t *testing.T) {
	t.Parallel()

	llmEnv := func() map[string]string {
		env := baseValidEnv()
		env["REVIEW_MODE"] = "llm"
		env["LLM_BASE_URL"] = "https://llm.example.test/v1"
		env["LLM_MODEL"] = "gpt-5"
		return env
	}

	t.Run("alert mode without notifier is notifier-less at config level", func(t *testing.T) {
		// REVIEW_MODE=alert REQUIRES an active human notifier. The rejection is
		// enforced at the composition root (cmd/karinokagi WireManager, covered
		// by TestWireManager); at config level the predicate used there must be
		// exact. [REGRESSION]
		env := baseValidEnv()
		cfg, err := LoadWithEnv(nil, env)
		if err != nil {
			t.Fatalf("[REGRESSION] LoadWithEnv(alert, no notifier) error = %v", err)
		}
		if cfg.ReviewMode != ReviewModeAlert {
			t.Errorf("[REGRESSION] ReviewMode = %q, want alert", cfg.ReviewMode)
		}
		if cfg.HasHumanNotifier() {
			t.Errorf("[REGRESSION] HasHumanNotifier() = true without any notifier configured")
		}

		env["WEBHOOK_URL"] = "https://hooks.example.test/karinokagi"
		cfg2, err := LoadWithEnv(nil, env)
		if err != nil {
			t.Fatalf("[REGRESSION] LoadWithEnv(alert, webhook) error = %v", err)
		}
		if !cfg2.HasHumanNotifier() {
			t.Errorf("[REGRESSION] HasHumanNotifier() = false with WEBHOOK_URL configured")
		}
	})

	t.Run("llm error fallback ask-human without notifier degrades to deny", func(t *testing.T) {
		// [REGRESSION]: EffectiveLLMErrorFallback must never promise an escalation
		// path that cannot reach a human. P8 setup adaptation: Validate now
		// rejects REVIEW_MODE=llm without a notifier at startup, so this case
		// validates WITH a notifier and then clears WebhookURL to simulate the
		// runtime condition (same pattern as the mcpserver P1 fails-closed tests).
		// All assertions below are unchanged.
		env := llmEnv()
		env["LLM_ERROR_FALLBACK"] = "ask-human"
		env["WEBHOOK_URL"] = "https://hooks.example.test/karinokagi"
		cfg, err := LoadWithEnv(nil, env)
		if err != nil {
			t.Fatalf("LoadWithEnv error = %v", err)
		}
		cfg.WebhookURL = ""
		if cfg.HasHumanNotifier() {
			t.Fatalf("test setup: notifier unexpectedly configured")
		}
		if got := cfg.EffectiveLLMErrorFallback(); got != LLMErrorFallbackDeny {
			t.Errorf("[REGRESSION] EffectiveLLMErrorFallback() = %q, want deny", got)
		}
	})

	t.Run("llm error fallback ask-human with notifier remains ask-human", func(t *testing.T) {
		// [REGRESSION]
		env := llmEnv()
		env["LLM_ERROR_FALLBACK"] = "ask-human"
		env["WEBHOOK_URL"] = "https://hooks.example.test/karinokagi"
		cfg, err := LoadWithEnv(nil, env)
		if err != nil {
			t.Fatalf("LoadWithEnv error = %v", err)
		}
		if got := cfg.EffectiveLLMErrorFallback(); got != LLMErrorFallbackAskHuman {
			t.Errorf("[REGRESSION] EffectiveLLMErrorFallback() = %q, want ask-human", got)
		}
	})

	t.Run("llm mode without notifier rejected by Validate", func(t *testing.T) {
		// [INTENDED-FAILURE]: REVIEW_MODE=llm exposes the three-action reviewer
		// contract (allow/deny/ask-human). ask-human MUST NOT be offered when no
		// human notifier is configured: either reject at validation/startup or
		// convert ask-human to fail-closed denial before PendingReview. PLAN 3.6
		// prefers startup rejection, so Validate must fail here.
		for _, fallback := range []string{"ask-human", "deny"} {
			env := llmEnv()
			env["LLM_ERROR_FALLBACK"] = fallback
			cfg, err := LoadWithEnv(nil, env)
			if err == nil {
				t.Errorf("[INTENDED-FAILURE] REVIEW_MODE=llm with LLM_ERROR_FALLBACK=%s and no human notifier passed Validate (ask-human escalation would be a notification black hole)", fallback)
				continue
			}
			if cfg != nil {
				t.Errorf("expected nil config on validation failure, got non-nil")
			}
		}
	})

	t.Run("llm mode with notifier validates cleanly", func(t *testing.T) {
		// [REGRESSION] control: with a notifier configured, llm mode must stay valid.
		env := llmEnv()
		env["LLM_ERROR_FALLBACK"] = "ask-human"
		env["WEBHOOK_URL"] = "https://hooks.example.test/karinokagi"
		if _, err := LoadWithEnv(nil, env); err != nil {
			t.Errorf("[REGRESSION] LoadWithEnv(llm, webhook notifier) error = %v", err)
		}
	})
}
