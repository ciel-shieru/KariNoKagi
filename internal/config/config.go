package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/spf13/pflag"
	"k8s.io/apimachinery/pkg/util/validation"

	"karinokagi.jjgadgets.tech/internal/logging"
)

// NetworkPolicyKind selects the single active Kubernetes network policy backend.
type NetworkPolicyKind string

const (
	PolicyKindKubernetes          NetworkPolicyKind = "kubernetes"
	PolicyKindCilium              NetworkPolicyKind = "cilium"
	PolicyKindKubeNetworkPolicies NetworkPolicyKind = "kube-network-policies"
)

// CiliumDNSRuleMode selects how companion kube-dns port 53 rules.dns entries are built.
type CiliumDNSRuleMode string

const (
	CiliumDNSRuleWildcard CiliumDNSRuleMode = "wildcard"
	CiliumDNSRuleStrict   CiliumDNSRuleMode = "strict"
)

// CNPAPIVersion selects the ClusterNetworkPolicy API version for kube-network-policies.
type CNPAPIVersion string

const (
	CNPAPIVersionV1Beta1  CNPAPIVersion = "v1beta1"
	CNPAPIVersionV1Alpha2 CNPAPIVersion = "v1alpha2"
)

// ValidityMode selects how granted policies expire or are revoked.
type ValidityMode string

const (
	ValidityModeTTL     ValidityMode = "ttl"
	ValidityModeTurn    ValidityMode = "turn"
	ValidityModeSession ValidityMode = "session"
)

// ReviewMode selects the primary review subsystem.
type ReviewMode string

const (
	ReviewModeAlert ReviewMode = "alert"
	ReviewModeLLM   ReviewMode = "llm"
)

// LLMAPIMode selects the OpenAI-compatible wire protocol.
type LLMAPIMode string

const (
	LLMAPIModeChatCompletions LLMAPIMode = "chat_completions"
	LLMAPIModeResponses       LLMAPIMode = "responses"
)

// LLMErrorFallback selects fail-closed behavior when the Reviewer LLM errors.
// "allow" is intentionally impossible.
type LLMErrorFallback string

const (
	LLMErrorFallbackDeny     LLMErrorFallback = "deny"
	LLMErrorFallbackAskHuman LLMErrorFallback = "ask-human"
)

// PromptTrustMin selects the minimum prompt provenance trust level required for
// automatic LLM allow decisions (ADR 0018). "missing" is intentionally impossible.
type PromptTrustMin string

const (
	PromptTrustMinVerified   PromptTrustMin = "verified"
	PromptTrustMinUnverified PromptTrustMin = "unverified"
)

const maxLLMSecurityPostureBytes = 64 << 10 // 64 KiB

// AuthorizedSubject is an immutable (namespace, serviceAccount) pair permitted
// to call KariNoKagi attestation and lifecycle endpoints.
type AuthorizedSubject struct {
	Namespace      string
	ServiceAccount string
}

// Config holds all runtime settings for KariNoKagi loaded from environment
// variables (primary) with CLI pflag overrides.
type Config struct {
	// Core & Domain
	DomainPrefix          string   `env:"DOMAIN_PREFIX"`
	LegacyDomainPrefixes  []string `env:"LEGACY_DOMAIN_PREFIXES" envSeparator:","`
	LogLevel              string   `env:"LOG_LEVEL"`
	PodNamespace          string   `env:"POD_NAMESPACE"`
	PodName               string   `env:"POD_NAME"`
	ServiceAccountName    string   `env:"SERVICE_ACCOUNT_NAME"`
	MCPListenAddr         string   `env:"MCP_LISTEN_ADDR"`
	WebhookListenAddr     string   `env:"WEBHOOK_LISTEN_ADDR"`
	WebhookCertDir        string   `env:"WEBHOOK_CERT_DIR"`
	PeerListenAddr        string   `env:"PEER_LISTEN_ADDR"`
	PeerCertDir           string   `env:"PEER_CERT_DIR"`
	PeerTokenPath         string   `env:"PEER_TOKEN_PATH"`
	PeerHeadlessService   string   `env:"PEER_HEADLESS_SERVICE"`
	PeerTLSRequireMLDSA87 bool     `env:"PEER_TLS_REQUIRE_MLDASA87"`
	MetricsListenAddr     string   `env:"METRICS_LISTEN_ADDR"`
	HealthProbeAddr       string   `env:"HEALTH_PROBE_ADDR"`
	PublicBaseURL         string   `env:"PUBLIC_BASE_URL"`
	LeaderElectionEnabled bool     `env:"LEADER_ELECTION_ENABLED"`
	LeaderElectionID      string   `env:"LEADER_ELECTION_ID"`

	// Policy Backend
	NetworkPolicyKind NetworkPolicyKind `env:"NETWORK_POLICY_KIND"`
	CiliumDNSRuleMode CiliumDNSRuleMode `env:"CILIUM_DNS_RULE_MODE"`
	CNPAPIVersion     CNPAPIVersion     `env:"CNP_API_VERSION"`
	CNPTier           string            `env:"CNP_TIER"`
	CNPPriority       int32             `env:"CNP_PRIORITY"`

	// Enrollment & Auth
	AllowedAudiences       []string            `env:"ALLOWED_AUDIENCES" envSeparator:","`
	AuthorizedSubjectsRaw  []string            `env:"AUTHORIZED_SUBJECTS" envSeparator:","`
	AuthorizedSubjects     []AuthorizedSubject `env:"-"`
	TokenExpirationSeconds int64               `env:"TOKEN_EXPIRATION_SECONDS"`
	TokenFileMode          int32               `env:"TOKEN_FILE_MODE"`
	AttestationTTL         time.Duration       `env:"ATTESTATION_TTL"`

	// Guardrails
	BlockedCIDRs                []string       `env:"BLOCKED_CIDRS" envSeparator:","`
	ParsedBlockedCIDRs          []netip.Prefix `env:"-"`
	MinIPv4PrefixLen            int            `env:"MIN_IPV4_PREFIX_LEN"`
	MinIPv6PrefixLen            int            `env:"MIN_IPV6_PREFIX_LEN"`
	BlockedFQDNPatterns         []string       `env:"BLOCKED_FQDN_PATTERNS" envSeparator:","`
	BlockedTargetNamespaces     []string       `env:"BLOCKED_TARGET_NAMESPACES" envSeparator:","`
	RequireHumanFQDNPatterns    []string       `env:"REQUIRE_HUMAN_FQDN_PATTERNS" envSeparator:","`
	RequireHumanPorts           []int32        `env:"REQUIRE_HUMAN_PORTS" envSeparator:","`
	RequireHumanPodDestinations bool           `env:"REQUIRE_HUMAN_POD_DESTINATIONS"`

	// Validity & Retention
	ValidityMode    ValidityMode  `env:"VALIDITY_MODE"`
	DefaultGrantTTL time.Duration `env:"DEFAULT_GRANT_TTL"`
	MaxGrantTTL     time.Duration `env:"MAX_GRANT_TTL"`
	AuditRetention  time.Duration `env:"AUDIT_RETENTION"`

	// Review & Presets
	ReviewMode           ReviewMode    `env:"REVIEW_MODE"`
	ReviewTimeout        time.Duration `env:"REVIEW_TIMEOUT"`
	DenyReasonPresetsRaw string        `env:"DENY_REASON_PRESETS"`
	DenyReasonPresets    []string      `env:"-"`

	// LLM Auto-Reviewer
	LLMAPIMode                 LLMAPIMode       `env:"LLM_API_MODE"`
	LLMJSONObjectFallback      bool             `env:"LLM_JSON_OBJECT_FALLBACK"`
	LLMBaseURL                 string           `env:"LLM_BASE_URL"`
	LLMAllowInsecureHTTP       bool             `env:"LLM_ALLOW_INSECURE_HTTP"`
	LLMAPIKey                  logging.Secret   `env:"LLM_API_KEY"`
	LLMModel                   string           `env:"LLM_MODEL"`
	LLMTimeout                 time.Duration    `env:"LLM_TIMEOUT"`
	LLMTemperature             float64          `env:"LLM_TEMPERATURE"`
	LLMSecurityPosture         string           `env:"LLM_SECURITY_POSTURE"`
	LLMSecurityPostureFile     string           `env:"LLM_SECURITY_POSTURE_FILE"`
	LLMErrorFallback           LLMErrorFallback `env:"LLM_ERROR_FALLBACK"`
	PromptTrustMinForAutoAllow PromptTrustMin   `env:"PROMPT_TRUST_MIN_FOR_AUTO_ALLOW"`

	// Notification Providers
	WebhookURL     string         `env:"WEBHOOK_URL"`
	WebhookSecret  logging.Secret `env:"WEBHOOK_SECRET"`
	WebhookTimeout time.Duration  `env:"WEBHOOK_TIMEOUT"`

	NtfyURL                  string         `env:"NTFY_URL"`
	NtfyTopic                string         `env:"NTFY_TOPIC"`
	NtfyToken                logging.Secret `env:"NTFY_TOKEN"`
	NtfyUsername             string         `env:"NTFY_USERNAME"`
	NtfyPassword             logging.Secret `env:"NTFY_PASSWORD"`
	NtfyQuickDenyPresetIndex int            `env:"NTFY_QUICK_DENY_PRESET_INDEX"`

	MatrixHomeserverURL string         `env:"MATRIX_HOMESERVER_URL"`
	MatrixRoomID        string         `env:"MATRIX_ROOM_ID"`
	MatrixAccessToken   logging.Secret `env:"MATRIX_ACCESS_TOKEN"`
	MatrixAllowedUsers  []string       `env:"MATRIX_ALLOWED_USERS" envSeparator:","`

	DiscordBotToken       logging.Secret `env:"DISCORD_BOT_TOKEN"`
	DiscordChannelID      string         `env:"DISCORD_CHANNEL_ID"`
	DiscordAllowedUserIDs []string       `env:"DISCORD_ALLOWED_USER_IDS" envSeparator:","`
	DiscordAllowedRoleIDs []string       `env:"DISCORD_ALLOWED_ROLE_IDS" envSeparator:","`

	TelegramBotToken       logging.Secret `env:"TELEGRAM_BOT_TOKEN"`
	TelegramChatID         string         `env:"TELEGRAM_CHAT_ID"`
	TelegramAllowedUserIDs []int64        `env:"TELEGRAM_ALLOWED_USER_IDS" envSeparator:","`

	PushoverAPIToken logging.Secret `env:"PUSHOVER_API_TOKEN"`
	PushoverUserKey  logging.Secret `env:"PUSHOVER_USER_KEY"`
	PushoverAPIURL   string         `env:"PUSHOVER_API_URL"`
}

// DefaultBlockedCIDRs returns the security-first default blocked CIDR list from
// PLAN.md §6.2, intentionally excluding CGNAT 100.64.0.0/10. Default routes
// (0.0.0.0/0, 0.0.0.0/1, 128.0.0.0/1, ::/0, ::/1, 8000::/1) are caught by both
// MinIPv4PrefixLen/MinIPv6PrefixLen and overlap with these specific ranges;
// IPv4-mapped IPv6 (::ffff:0:0/96) and well-known NAT64 (64:ff9b::/96) are
// blocked to prevent IPv6 bypasses of IPv4 RFC1918/metadata guardrails.
func DefaultBlockedCIDRs() []string {
	return []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"fe80::/10",
		"127.0.0.0/8",
		"0.0.0.0/8",
		"::1/128",
		"224.0.0.0/4",
		"ff00::/8",
		"fc00::/7",
		"::ffff:0:0/96",
		"64:ff9b::/96",
	}
}

// DefaultBlockedFQDNPatterns returns the default blocked FQDN patterns from PLAN.md §6.2.
func DefaultBlockedFQDNPatterns() []string {
	return []string{
		"*",
		"localhost",
		"*.localhost",
		"cluster.local",
		"*.cluster.local",
		"*.internal",
	}
}

// DefaultDenyReasonPresets returns the 5 actionable deny reason presets from PLAN.md §8.1.
func DefaultDenyReasonPresets() []string {
	return []string{
		"Destination is not permitted by operator security policy.",
		"Grouped request mixes allowed and disallowed destinations or ports; split and retry individually with only necessary targets.",
		"Requested wildcard FQDN or CIDR prefix is too broad; request exact hostnames or narrower prefixes.",
		"Justification is too vague; explain specifically what data or endpoint is needed and why.",
		"Use an internal cluster service, cache, or approved search MCP tool instead of direct external egress.",
	}
}

// DefaultConfig returns a Config initialized with all documented defaults from PLAN.md.
func DefaultConfig() *Config {
	return &Config{
		DomainPrefix:               DefaultDomainPrefix,
		LogLevel:                   "info",
		PodNamespace:               "karinokagi",
		ServiceAccountName:         "karinokagi",
		MCPListenAddr:              ":8080",
		WebhookListenAddr:          ":8443",
		WebhookCertDir:             "/tmp/k8s-webhook-server/serving-certs",
		PeerListenAddr:             ":8444",
		PeerCertDir:                "/tmp/k8s-webhook-server/serving-certs",
		PeerTokenPath:              "/var/run/secrets/karinokagi/peer/token",
		PeerHeadlessService:        "karinokagi-peer",
		PeerTLSRequireMLDSA87:      true,
		MetricsListenAddr:          ":8081",
		HealthProbeAddr:            ":8082",
		LeaderElectionEnabled:      true,
		LeaderElectionID:           "karinokagi-leader-lock",
		NetworkPolicyKind:          PolicyKindCilium,
		CiliumDNSRuleMode:          CiliumDNSRuleWildcard,
		CNPAPIVersion:              CNPAPIVersionV1Beta1,
		CNPTier:                    "Admin",
		CNPPriority:                100,
		AllowedAudiences:           []string{DefaultDomainPrefix},
		TokenExpirationSeconds:     900,
		TokenFileMode:              0o440,
		AttestationTTL:             15 * time.Second,
		BlockedCIDRs:               DefaultBlockedCIDRs(),
		MinIPv4PrefixLen:           8,
		MinIPv6PrefixLen:           16,
		BlockedFQDNPatterns:        DefaultBlockedFQDNPatterns(),
		BlockedTargetNamespaces:    []string{"kube-system"},
		ValidityMode:               ValidityModeTTL,
		DefaultGrantTTL:            15 * time.Minute,
		MaxGrantTTL:                time.Hour,
		AuditRetention:             24 * time.Hour,
		ReviewMode:                 ReviewModeAlert,
		ReviewTimeout:              5 * time.Minute,
		DenyReasonPresets:          DefaultDenyReasonPresets(),
		LLMAPIMode:                 LLMAPIModeChatCompletions,
		LLMTimeout:                 30 * time.Second,
		LLMTemperature:             0.0,
		LLMErrorFallback:           LLMErrorFallbackDeny,
		PromptTrustMinForAutoAllow: PromptTrustMinUnverified,
		WebhookTimeout:             10 * time.Second,
		NtfyQuickDenyPresetIndex:   2,
		PushoverAPIURL:             "https://api.pushover.net/1/messages.json",
	}
}

// Load parses configuration from the process environment and CLI args, then
// validates all settings fail-closed.
func Load(args []string) (*Config, error) {
	return LoadWithEnv(args, nil)
}

// LoadWithEnv parses configuration from envMap (or os.Environ() when envMap is
// nil), applies CLI pflag overrides from args, and runs Validate().
func LoadWithEnv(args []string, envMap map[string]string) (*Config, error) {
	cfg := DefaultConfig()

	opts := env.Options{}
	if envMap != nil {
		opts.Environment = envMap
	}
	if err := env.ParseWithOptions(cfg, opts); err != nil {
		return nil, fmt.Errorf("parse environment config: %w", err)
	}

	if err := bindAndParseFlags(cfg, args); err != nil {
		return nil, fmt.Errorf("parse CLI flags: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func bindAndParseFlags(cfg *Config, args []string) error {
	fs := pflag.NewFlagSet("karinokagi", pflag.ContinueOnError)

	// Core & Domain
	fs.StringVar(&cfg.DomainPrefix, "domain-prefix", cfg.DomainPrefix, "Primary label/annotation/audience domain prefix")
	fs.StringSliceVar(&cfg.LegacyDomainPrefixes, "legacy-domain-prefixes", cfg.LegacyDomainPrefixes, "Legacy domain prefixes to include in cleanup sweeps")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Structured JSON log level (debug, info, warn, error)")
	fs.StringVar(&cfg.PodNamespace, "pod-namespace", cfg.PodNamespace, "Controller Pod namespace")
	fs.StringVar(&cfg.PodName, "pod-name", cfg.PodName, "Controller Pod name")
	fs.StringVar(&cfg.ServiceAccountName, "service-account-name", cfg.ServiceAccountName, "Controller ServiceAccount name")
	fs.StringVar(&cfg.MCPListenAddr, "mcp-listen-addr", cfg.MCPListenAddr, "HTTP listen address for /mcp, /api/v1/*, and /review/*")
	fs.StringVar(&cfg.WebhookListenAddr, "webhook-listen-addr", cfg.WebhookListenAddr, "HTTPS listen address for /mutate-pod webhook")
	fs.StringVar(&cfg.WebhookCertDir, "webhook-cert-dir", cfg.WebhookCertDir, "Directory containing webhook TLS cert and key")
	fs.StringVar(&cfg.PeerListenAddr, "peer-listen-addr", cfg.PeerListenAddr, "HTTPS listen address for internal peer RAM lookups")
	fs.StringVar(&cfg.PeerCertDir, "peer-cert-dir", cfg.PeerCertDir, "Directory containing peer HTTPS TLS cert and key")
	fs.StringVar(&cfg.PeerTokenPath, "peer-token-path", cfg.PeerTokenPath, "Path to projected ServiceAccount token for peer authentication")
	fs.StringVar(&cfg.PeerHeadlessService, "peer-headless-service", cfg.PeerHeadlessService, "Headless Service name for peer EndpointSlice discovery")
	fs.BoolVar(&cfg.PeerTLSRequireMLDSA87, "peer-tls-require-mldsa87", cfg.PeerTLSRequireMLDSA87, "Require ML-DSA-87 peer certificate chains on :8444 (false only for the documented ECDSA P-521 legacy override)")
	fs.StringVar(&cfg.MetricsListenAddr, "metrics-listen-addr", cfg.MetricsListenAddr, "Metrics listen address")
	fs.StringVar(&cfg.HealthProbeAddr, "health-probe-addr", cfg.HealthProbeAddr, "Health probe listen address")
	fs.StringVar(&cfg.PublicBaseURL, "public-base-url", cfg.PublicBaseURL, "Base URL for signed HTML review card and callback links")
	fs.BoolVar(&cfg.LeaderElectionEnabled, "leader-election", cfg.LeaderElectionEnabled, "Enable Kubernetes Lease leader election")
	fs.StringVar(&cfg.LeaderElectionID, "leader-election-id", cfg.LeaderElectionID, "Kubernetes Lease name for leader election")

	// Policy Backend
	fs.StringVar((*string)(&cfg.NetworkPolicyKind), "network-policy-kind", string(cfg.NetworkPolicyKind), "Active policy backend (kubernetes|cilium|kube-network-policies)")
	fs.StringVar((*string)(&cfg.CiliumDNSRuleMode), "cilium-dns-rule-mode", string(cfg.CiliumDNSRuleMode), "Cilium kube-dns rules.dns mode (wildcard|strict)")
	fs.StringVar((*string)(&cfg.CNPAPIVersion), "cnp-api-version", string(cfg.CNPAPIVersion), "ClusterNetworkPolicy API version (v1beta1|v1alpha2)")
	fs.StringVar(&cfg.CNPTier, "cnp-tier", cfg.CNPTier, "ClusterNetworkPolicy tier (Admin|Baseline)")
	fs.Int32Var(&cfg.CNPPriority, "cnp-priority", cfg.CNPPriority, "ClusterNetworkPolicy priority (0-1000)")

	// Enrollment & Auth
	fs.StringSliceVar(&cfg.AllowedAudiences, "allowed-audiences", cfg.AllowedAudiences, "Allowed TokenReview audiences")
	fs.StringSliceVar(&cfg.AuthorizedSubjectsRaw, "authorized-subjects", cfg.AuthorizedSubjectsRaw, "Allowlisted namespace:serviceaccount subjects")
	fs.Int64Var(&cfg.TokenExpirationSeconds, "token-expiration-seconds", cfg.TokenExpirationSeconds, "Projected ServiceAccount token expiration seconds (600..3600)")
	fs.Int32Var(&cfg.TokenFileMode, "token-file-mode", cfg.TokenFileMode, "Read-only file mode for projected token volume")
	fs.DurationVar(&cfg.AttestationTTL, "attestation-ttl", cfg.AttestationTTL, "Single-use attestation RAM TTL")

	// Guardrails
	fs.StringSliceVar(&cfg.BlockedCIDRs, "blocked-cidrs", cfg.BlockedCIDRs, "Blocked destination CIDRs")
	fs.IntVar(&cfg.MinIPv4PrefixLen, "min-ipv4-prefix-len", cfg.MinIPv4PrefixLen, "Minimum allowed IPv4 CIDR prefix length")
	fs.IntVar(&cfg.MinIPv6PrefixLen, "min-ipv6-prefix-len", cfg.MinIPv6PrefixLen, "Minimum allowed IPv6 CIDR prefix length")
	fs.StringSliceVar(&cfg.BlockedFQDNPatterns, "blocked-fqdn-patterns", cfg.BlockedFQDNPatterns, "Blocked destination FQDN patterns")
	fs.StringSliceVar(&cfg.BlockedTargetNamespaces, "blocked-target-namespaces", cfg.BlockedTargetNamespaces, "Blocked target namespaces for pod destinations")
	fs.StringSliceVar(&cfg.RequireHumanFQDNPatterns, "require-human-fqdn-patterns", cfg.RequireHumanFQDNPatterns, "FQDN glob patterns that deterministically require human approval")
	fs.Int32SliceVar(&cfg.RequireHumanPorts, "require-human-ports", cfg.RequireHumanPorts, "Destination TCP/UDP ports that deterministically require human approval")
	fs.BoolVar(&cfg.RequireHumanPodDestinations, "require-human-pod-destinations", cfg.RequireHumanPodDestinations, "Deterministically require human approval for pod-selector destinations")

	// Validity & Retention
	fs.StringVar((*string)(&cfg.ValidityMode), "validity-mode", string(cfg.ValidityMode), "Grant validity mode (ttl|turn|session)")
	fs.DurationVar(&cfg.DefaultGrantTTL, "default-grant-ttl", cfg.DefaultGrantTTL, "Default TTL when agent omits duration")
	fs.DurationVar(&cfg.MaxGrantTTL, "max-grant-ttl", cfg.MaxGrantTTL, "Hard upper bound TTL for all grants")
	fs.DurationVar(&cfg.AuditRetention, "audit-retention", cfg.AuditRetention, "Retention duration for terminal NetworkAccessRequest CRs")

	// Review & Presets
	fs.StringVar((*string)(&cfg.ReviewMode), "review-mode", string(cfg.ReviewMode), "Review mode (alert|llm)")
	fs.DurationVar(&cfg.ReviewTimeout, "review-timeout", cfg.ReviewTimeout, "Timeout before PendingReview auto-denies")
	fs.StringVar(&cfg.DenyReasonPresetsRaw, "deny-reason-presets", cfg.DenyReasonPresetsRaw, "Semicolon-separated or JSON array of preset deny reasons")

	// LLM Auto-Reviewer
	fs.StringVar((*string)(&cfg.LLMAPIMode), "llm-api-mode", string(cfg.LLMAPIMode), "OpenAI-compatible API mode (chat_completions|responses)")
	fs.BoolVar(&cfg.LLMJSONObjectFallback, "llm-json-object-fallback", cfg.LLMJSONObjectFallback, "Fallback to json_object response format for local engines")
	fs.StringVar(&cfg.LLMBaseURL, "llm-base-url", cfg.LLMBaseURL, "Base URL for OpenAI-compatible Reviewer LLM")
	fs.BoolVar(&cfg.LLMAllowInsecureHTTP, "llm-allow-insecure-http", cfg.LLMAllowInsecureHTTP, "Allow plaintext http:// LLM_BASE_URL (default requires https://)")
	fs.Var(&cfg.LLMAPIKey, "llm-api-key", "API key for Reviewer LLM")
	fs.StringVar(&cfg.LLMModel, "llm-model", cfg.LLMModel, "Model name for Reviewer LLM")
	fs.DurationVar(&cfg.LLMTimeout, "llm-timeout", cfg.LLMTimeout, "HTTP timeout for Reviewer LLM")
	fs.Float64Var(&cfg.LLMTemperature, "llm-temperature", cfg.LLMTemperature, "Sampling temperature for Reviewer LLM")
	fs.StringVar(&cfg.LLMSecurityPosture, "llm-security-posture", cfg.LLMSecurityPosture, "Operator security posture prompt text")
	fs.StringVar(&cfg.LLMSecurityPostureFile, "llm-security-posture-file", cfg.LLMSecurityPostureFile, "Path to file containing operator security posture prompt")
	fs.StringVar((*string)(&cfg.LLMErrorFallback), "llm-error-fallback", string(cfg.LLMErrorFallback), "Fallback action on LLM error (deny|ask-human)")
	fs.StringVar((*string)(&cfg.PromptTrustMinForAutoAllow), "prompt-trust-min-for-auto-allow", string(cfg.PromptTrustMinForAutoAllow), "Minimum prompt provenance trust required for LLM auto-allow (verified|unverified)")

	// Notification Providers
	fs.StringVar(&cfg.WebhookURL, "webhook-url", cfg.WebhookURL, "Custom HTTP webhook URL")
	fs.Var(&cfg.WebhookSecret, "webhook-secret", "HMAC-SHA256 secret for custom HTTP webhook")
	fs.DurationVar(&cfg.WebhookTimeout, "webhook-timeout", cfg.WebhookTimeout, "Timeout for custom HTTP webhook calls")

	fs.StringVar(&cfg.NtfyURL, "ntfy-url", cfg.NtfyURL, "ntfy server base URL")
	fs.StringVar(&cfg.NtfyTopic, "ntfy-topic", cfg.NtfyTopic, "ntfy topic name")
	fs.Var(&cfg.NtfyToken, "ntfy-token", "ntfy Bearer token")
	fs.StringVar(&cfg.NtfyUsername, "ntfy-username", cfg.NtfyUsername, "ntfy Basic auth username")
	fs.Var(&cfg.NtfyPassword, "ntfy-password", "ntfy Basic auth password")
	fs.IntVar(&cfg.NtfyQuickDenyPresetIndex, "ntfy-quick-deny-preset-index", cfg.NtfyQuickDenyPresetIndex, "1-based preset index used for ntfy quick-deny action button")

	fs.StringVar(&cfg.MatrixHomeserverURL, "matrix-homeserver-url", cfg.MatrixHomeserverURL, "Matrix homeserver URL")
	fs.StringVar(&cfg.MatrixRoomID, "matrix-room-id", cfg.MatrixRoomID, "Matrix room ID")
	fs.Var(&cfg.MatrixAccessToken, "matrix-access-token", "Matrix bot access token")
	fs.StringSliceVar(&cfg.MatrixAllowedUsers, "matrix-allowed-users", cfg.MatrixAllowedUsers, "Allowed Matrix user IDs")

	fs.Var(&cfg.DiscordBotToken, "discord-bot-token", "Discord bot token")
	fs.StringVar(&cfg.DiscordChannelID, "discord-channel-id", cfg.DiscordChannelID, "Discord channel ID")
	fs.StringSliceVar(&cfg.DiscordAllowedUserIDs, "discord-allowed-user-ids", cfg.DiscordAllowedUserIDs, "Allowed Discord user IDs")
	fs.StringSliceVar(&cfg.DiscordAllowedRoleIDs, "discord-allowed-role-ids", cfg.DiscordAllowedRoleIDs, "Allowed Discord role IDs")

	fs.Var(&cfg.TelegramBotToken, "telegram-bot-token", "Telegram bot token")
	fs.StringVar(&cfg.TelegramChatID, "telegram-chat-id", cfg.TelegramChatID, "Telegram chat ID")
	fs.Int64SliceVar(&cfg.TelegramAllowedUserIDs, "telegram-allowed-user-ids", cfg.TelegramAllowedUserIDs, "Allowed Telegram user IDs")

	fs.Var(&cfg.PushoverAPIToken, "pushover-api-token", "Pushover application API token")
	fs.Var(&cfg.PushoverUserKey, "pushover-user-key", "Pushover user/group key")
	fs.StringVar(&cfg.PushoverAPIURL, "pushover-api-url", cfg.PushoverAPIURL, "Pushover API messages endpoint")

	return fs.Parse(args)
}

// Validate normalizes derived fields and enforces fail-closed invariants across
// all configuration values.
func (c *Config) Validate() error {
	var errs []error

	c.DomainPrefix = strings.TrimSpace(c.DomainPrefix)
	if msgs := validation.IsDNS1123Subdomain(c.DomainPrefix); len(msgs) > 0 {
		errs = append(errs, fmt.Errorf("DOMAIN_PREFIX %q must be a valid DNS-1123 subdomain: %s", c.DomainPrefix, strings.Join(msgs, "; ")))
	}

	c.LegacyDomainPrefixes = cleanSlice(c.LegacyDomainPrefixes)
	for _, legacy := range c.LegacyDomainPrefixes {
		if msgs := validation.IsDNS1123Subdomain(legacy); len(msgs) > 0 {
			errs = append(errs, fmt.Errorf("LEGACY_DOMAIN_PREFIXES entry %q must be a valid DNS-1123 subdomain: %s", legacy, strings.Join(msgs, "; ")))
		}
	}

	if _, err := logging.ParseLevel(c.LogLevel); err != nil {
		errs = append(errs, fmt.Errorf("LOG_LEVEL: %w", err))
	}

	if strings.TrimSpace(c.PodNamespace) == "" {
		errs = append(errs, errors.New("POD_NAMESPACE must be non-empty"))
	}

	c.PeerTokenPath = strings.TrimSpace(c.PeerTokenPath)
	if c.PeerTokenPath == "" {
		errs = append(errs, errors.New("PEER_TOKEN_PATH must be non-empty"))
	}

	c.PublicBaseURL = strings.TrimSpace(c.PublicBaseURL)
	if c.PublicBaseURL != "" {
		if err := validateHTTPURL("PUBLIC_BASE_URL", c.PublicBaseURL); err != nil {
			errs = append(errs, err)
		}
	}

	// Policy backend validation.
	switch c.NetworkPolicyKind {
	case PolicyKindKubernetes, PolicyKindCilium, PolicyKindKubeNetworkPolicies:
	default:
		errs = append(errs, fmt.Errorf("NETWORK_POLICY_KIND %q must be one of kubernetes, cilium, kube-network-policies", c.NetworkPolicyKind))
	}
	switch c.CiliumDNSRuleMode {
	case CiliumDNSRuleWildcard, CiliumDNSRuleStrict:
	default:
		errs = append(errs, fmt.Errorf("CILIUM_DNS_RULE_MODE %q must be one of wildcard, strict", c.CiliumDNSRuleMode))
	}
	switch c.CNPAPIVersion {
	case CNPAPIVersionV1Beta1, CNPAPIVersionV1Alpha2:
	default:
		errs = append(errs, fmt.Errorf("CNP_API_VERSION %q must be one of v1beta1, v1alpha2", c.CNPAPIVersion))
	}
	if c.CNPTier != "Admin" && c.CNPTier != "Baseline" {
		errs = append(errs, fmt.Errorf("CNP_TIER %q must be Admin or Baseline", c.CNPTier))
	}
	if c.CNPPriority < 0 || c.CNPPriority > 1000 {
		errs = append(errs, fmt.Errorf("CNP_PRIORITY %d must be between 0 and 1000", c.CNPPriority))
	}

	// Enrollment & Auth validation.
	c.AllowedAudiences = cleanSlice(c.AllowedAudiences)
	if len(c.AllowedAudiences) == 0 {
		errs = append(errs, errors.New("ALLOWED_AUDIENCES must contain at least one audience"))
	}

	subjects, err := parseAuthorizedSubjects(c.AuthorizedSubjectsRaw)
	if err != nil {
		errs = append(errs, err)
	} else {
		c.AuthorizedSubjects = subjects
	}

	if c.TokenExpirationSeconds < 600 || c.TokenExpirationSeconds > 3600 {
		errs = append(errs, fmt.Errorf("TOKEN_EXPIRATION_SECONDS %d must be between 600 and 3600", c.TokenExpirationSeconds))
	}
	if c.TokenFileMode <= 0 || (c.TokenFileMode & ^int32(0o444)) != 0 || (c.TokenFileMode&0o400) == 0 {
		errs = append(errs, fmt.Errorf("TOKEN_FILE_MODE %#o must be a read-only POSIX mode (e.g. 0400, 0440, 0444)", c.TokenFileMode))
	}
	if c.AttestationTTL <= 0 || c.AttestationTTL > 5*time.Minute {
		errs = append(errs, fmt.Errorf("ATTESTATION_TTL %v must be > 0 and <= 5m", c.AttestationTTL))
	}

	// Guardrails validation.
	c.BlockedCIDRs = cleanSlice(c.BlockedCIDRs)
	parsedCIDRs := make([]netip.Prefix, 0, len(c.BlockedCIDRs))
	for _, raw := range c.BlockedCIDRs {
		pfx, parseErr := netip.ParsePrefix(raw)
		if parseErr != nil {
			errs = append(errs, fmt.Errorf("BLOCKED_CIDRS invalid entry %q: %w", raw, parseErr))
			continue
		}
		parsedCIDRs = append(parsedCIDRs, pfx.Masked())
	}
	c.ParsedBlockedCIDRs = parsedCIDRs

	if c.MinIPv4PrefixLen < 0 || c.MinIPv4PrefixLen > 32 {
		errs = append(errs, fmt.Errorf("MIN_IPV4_PREFIX_LEN %d must be between 0 and 32", c.MinIPv4PrefixLen))
	}
	if c.MinIPv6PrefixLen < 0 || c.MinIPv6PrefixLen > 128 {
		errs = append(errs, fmt.Errorf("MIN_IPV6_PREFIX_LEN %d must be between 0 and 128", c.MinIPv6PrefixLen))
	}
	c.BlockedFQDNPatterns = cleanSlice(c.BlockedFQDNPatterns)
	c.BlockedTargetNamespaces = cleanSlice(c.BlockedTargetNamespaces)
	c.RequireHumanFQDNPatterns = cleanSlice(c.RequireHumanFQDNPatterns)
	for _, raw := range c.RequireHumanFQDNPatterns {
		if err := ValidateFQDNPattern(raw); err != nil {
			errs = append(errs, fmt.Errorf("REQUIRE_HUMAN_FQDN_PATTERNS invalid entry %q: %w", raw, err))
		}
	}
	if len(c.RequireHumanPorts) > 0 {
		portsValid := true
		for _, p := range c.RequireHumanPorts {
			if p < 1 || p > 65535 {
				errs = append(errs, fmt.Errorf("REQUIRE_HUMAN_PORTS entry %d must be between 1 and 65535", p))
				portsValid = false
			}
		}
		if portsValid {
			slices.Sort(c.RequireHumanPorts)
			c.RequireHumanPorts = slices.Compact(c.RequireHumanPorts)
		}
	}

	// Validity & Retention validation.
	switch c.ValidityMode {
	case ValidityModeTTL, ValidityModeTurn, ValidityModeSession:
	default:
		errs = append(errs, fmt.Errorf("VALIDITY_MODE %q must be one of ttl, turn, session", c.ValidityMode))
	}
	if c.DefaultGrantTTL <= 0 {
		errs = append(errs, fmt.Errorf("DEFAULT_GRANT_TTL %v must be > 0", c.DefaultGrantTTL))
	}
	if c.MaxGrantTTL <= 0 {
		errs = append(errs, fmt.Errorf("MAX_GRANT_TTL %v must be > 0", c.MaxGrantTTL))
	}
	if c.DefaultGrantTTL > c.MaxGrantTTL {
		errs = append(errs, fmt.Errorf("DEFAULT_GRANT_TTL (%v) must be <= MAX_GRANT_TTL (%v)", c.DefaultGrantTTL, c.MaxGrantTTL))
	}
	if c.AuditRetention <= 0 {
		errs = append(errs, fmt.Errorf("AUDIT_RETENTION %v must be > 0", c.AuditRetention))
	}

	// Review & Presets validation.
	switch c.ReviewMode {
	case ReviewModeAlert, ReviewModeLLM:
	default:
		errs = append(errs, fmt.Errorf("REVIEW_MODE %q must be one of alert, llm", c.ReviewMode))
	}
	if c.ReviewTimeout <= 0 {
		errs = append(errs, fmt.Errorf("REVIEW_TIMEOUT %v must be > 0", c.ReviewTimeout))
	}

	if strings.TrimSpace(c.DenyReasonPresetsRaw) != "" {
		presets, presetErr := ParseDenyReasonPresets(c.DenyReasonPresetsRaw)
		if presetErr != nil {
			errs = append(errs, fmt.Errorf("DENY_REASON_PRESETS: %w", presetErr))
		} else {
			c.DenyReasonPresets = presets
		}
	}
	if len(c.DenyReasonPresets) == 0 {
		errs = append(errs, errors.New("DENY_REASON_PRESETS must contain at least one preset"))
	}

	// LLM validation.
	switch c.LLMAPIMode {
	case LLMAPIModeChatCompletions, LLMAPIModeResponses:
	default:
		errs = append(errs, fmt.Errorf("LLM_API_MODE %q must be one of chat_completions, responses", c.LLMAPIMode))
	}
	switch c.LLMErrorFallback {
	case LLMErrorFallbackDeny, LLMErrorFallbackAskHuman:
	default:
		errs = append(errs, fmt.Errorf("LLM_ERROR_FALLBACK %q must be deny or ask-human (allow is forbidden)", c.LLMErrorFallback))
	}
	switch c.PromptTrustMinForAutoAllow {
	case PromptTrustMinVerified, PromptTrustMinUnverified:
	default:
		errs = append(errs, fmt.Errorf("PROMPT_TRUST_MIN_FOR_AUTO_ALLOW %q must be verified or unverified", c.PromptTrustMinForAutoAllow))
	}
	if c.LLMTimeout <= 0 {
		errs = append(errs, fmt.Errorf("LLM_TIMEOUT %v must be > 0", c.LLMTimeout))
	}
	if c.LLMTemperature < 0 || c.LLMTemperature > 2 {
		errs = append(errs, fmt.Errorf("LLM_TEMPERATURE %v must be between 0.0 and 2.0", c.LLMTemperature))
	}
	if strings.TrimSpace(c.LLMSecurityPostureFile) != "" {
		if _, err := c.ResolveLLMSecurityPosture(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.ReviewMode == ReviewModeLLM {
		if err := ValidateLLMBaseURL(c.LLMBaseURL, c.LLMAllowInsecureHTTP); err != nil {
			errs = append(errs, err)
		}
		if strings.TrimSpace(c.LLMModel) == "" {
			errs = append(errs, errors.New("LLM_MODEL is required when REVIEW_MODE=llm"))
		}
		// REVIEW_MODE=llm exposes the three-action reviewer contract (allow/deny/
		// ask-human), so ask-human escalation must be able to reach a human:
		// require at least one configured human notification provider regardless
		// of LLM_ERROR_FALLBACK (PLAN.md 2.6/3.6/5.5, ADR 0016 §4). Mirrors the
		// REVIEW_MODE=alert composition-root check in cmd/karinokagi.
		if !c.HasHumanNotifier() {
			errs = append(errs, errors.New("REVIEW_MODE=llm requires at least one configured human notification provider"))
		}
	} else if c.LLMBaseURL != "" {
		if err := ValidateLLMBaseURL(c.LLMBaseURL, c.LLMAllowInsecureHTTP); err != nil {
			errs = append(errs, err)
		}
	}

	// Notification providers fail-closed completeness checks.
	if c.WebhookURL != "" {
		if err := validateHTTPURL("WEBHOOK_URL", c.WebhookURL); err != nil {
			errs = append(errs, err)
		}
		if c.WebhookTimeout <= 0 {
			errs = append(errs, fmt.Errorf("WEBHOOK_TIMEOUT %v must be > 0", c.WebhookTimeout))
		}
	}

	if c.NtfyURL != "" || c.NtfyTopic != "" {
		if err := validateHTTPURL("NTFY_URL", c.NtfyURL); err != nil {
			errs = append(errs, err)
		}
		if strings.TrimSpace(c.NtfyTopic) == "" {
			errs = append(errs, errors.New("NTFY_TOPIC is required when NTFY_URL is configured"))
		}
		if c.PublicBaseURL == "" {
			errs = append(errs, errors.New("PUBLIC_BASE_URL is required when ntfy notifier is enabled"))
		}
		if c.NtfyQuickDenyPresetIndex < 1 || c.NtfyQuickDenyPresetIndex > len(c.DenyReasonPresets) {
			errs = append(errs, fmt.Errorf("NTFY_QUICK_DENY_PRESET_INDEX %d must be between 1 and %d", c.NtfyQuickDenyPresetIndex, len(c.DenyReasonPresets)))
		}
	}

	c.MatrixAllowedUsers = cleanSlice(c.MatrixAllowedUsers)
	if c.MatrixHomeserverURL != "" || c.MatrixRoomID != "" || c.MatrixAccessToken.IsSet() {
		if err := validateHTTPURL("MATRIX_HOMESERVER_URL", c.MatrixHomeserverURL); err != nil {
			errs = append(errs, err)
		}
		if strings.TrimSpace(c.MatrixRoomID) == "" {
			errs = append(errs, errors.New("MATRIX_ROOM_ID is required when Matrix notifier is enabled"))
		}
		if !c.MatrixAccessToken.IsSet() {
			errs = append(errs, errors.New("MATRIX_ACCESS_TOKEN is required when Matrix notifier is enabled"))
		}
		if len(c.MatrixAllowedUsers) == 0 {
			errs = append(errs, errors.New("MATRIX_ALLOWED_USERS must be non-empty when Matrix notifier is enabled"))
		}
	}

	c.DiscordAllowedUserIDs = cleanSlice(c.DiscordAllowedUserIDs)
	c.DiscordAllowedRoleIDs = cleanSlice(c.DiscordAllowedRoleIDs)
	if c.DiscordBotToken.IsSet() || c.DiscordChannelID != "" {
		if !c.DiscordBotToken.IsSet() {
			errs = append(errs, errors.New("DISCORD_BOT_TOKEN is required when Discord notifier is enabled"))
		}
		if strings.TrimSpace(c.DiscordChannelID) == "" {
			errs = append(errs, errors.New("DISCORD_CHANNEL_ID is required when Discord notifier is enabled"))
		}
		if len(c.DiscordAllowedUserIDs) == 0 && len(c.DiscordAllowedRoleIDs) == 0 {
			errs = append(errs, errors.New("DISCORD_ALLOWED_USER_IDS or DISCORD_ALLOWED_ROLE_IDS must be non-empty when Discord notifier is enabled"))
		}
	}

	if c.TelegramBotToken.IsSet() || c.TelegramChatID != "" {
		if !c.TelegramBotToken.IsSet() {
			errs = append(errs, errors.New("TELEGRAM_BOT_TOKEN is required when Telegram notifier is enabled"))
		}
		if strings.TrimSpace(c.TelegramChatID) == "" {
			errs = append(errs, errors.New("TELEGRAM_CHAT_ID is required when Telegram notifier is enabled"))
		}
		if len(c.TelegramAllowedUserIDs) == 0 {
			errs = append(errs, errors.New("TELEGRAM_ALLOWED_USER_IDS must be non-empty when Telegram notifier is enabled"))
		}
	}

	if c.PushoverAPIToken.IsSet() || c.PushoverUserKey.IsSet() {
		if !c.PushoverAPIToken.IsSet() {
			errs = append(errs, errors.New("PUSHOVER_API_TOKEN is required when Pushover notifier is enabled"))
		}
		if !c.PushoverUserKey.IsSet() {
			errs = append(errs, errors.New("PUSHOVER_USER_KEY is required when Pushover notifier is enabled"))
		}
		if c.PublicBaseURL == "" {
			errs = append(errs, errors.New("PUBLIC_BASE_URL is required when Pushover notifier is enabled"))
		}
		if err := validateHTTPURL("PUSHOVER_API_URL", c.PushoverAPIURL); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// IsCIDRBlocked evaluates a CIDR prefix against minimum prefix length floors,
// IPv4-mapped IPv6 unmapping, and ParsedBlockedCIDRs overlaps. Fails closed on
// invalid prefixes.
func (c *Config) IsCIDRBlocked(pfx netip.Prefix) (bool, string) {
	if !pfx.IsValid() {
		return true, "invalid CIDR prefix"
	}
	masked := pfx.Masked()
	addr := masked.Addr()

	if addr.Is4() && masked.Bits() < c.MinIPv4PrefixLen {
		return true, fmt.Sprintf("IPv4 prefix %s is broader than minimum allowed /%d", masked, c.MinIPv4PrefixLen)
	}
	if addr.Is6() && masked.Bits() < c.MinIPv6PrefixLen {
		return true, fmt.Sprintf("IPv6 prefix %s is broader than minimum allowed /%d", masked, c.MinIPv6PrefixLen)
	}

	for _, blocked := range c.ParsedBlockedCIDRs {
		if masked.Overlaps(blocked) {
			return true, fmt.Sprintf("CIDR %s overlaps blocked range %s", masked, blocked)
		}
	}

	// Defense-in-depth: even if an operator removes ::ffff:0:0/96 from
	// BLOCKED_CIDRS, unmap IPv4-mapped IPv6 prefixes and re-check against IPv4 rules.
	if addr.Is4In6() {
		v4Bits := max(masked.Bits()-96, 0)
		unmapped := netip.PrefixFrom(addr.Unmap(), v4Bits).Masked()
		if blocked, reason := c.IsCIDRBlocked(unmapped); blocked {
			return true, fmt.Sprintf("IPv4-mapped IPv6 %s rejected: %s", masked, reason)
		}
	}

	return false, ""
}

// ParseDenyReasonPresets parses either a JSON array of strings or a
// semicolon-separated list into a non-empty slice of trimmed preset strings.
func ParseDenyReasonPresets(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("must not be empty")
	}
	var out []string
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, fmt.Errorf("invalid JSON array: %w", err)
		}
	} else {
		out = strings.Split(trimmed, ";")
	}
	cleaned := cleanSlice(out)
	if len(cleaned) == 0 {
		return nil, errors.New("must contain at least one non-empty preset")
	}
	return cleaned, nil
}

func parseAuthorizedSubjects(raw []string) ([]AuthorizedSubject, error) {
	entries := cleanSlice(raw)
	if len(entries) == 0 {
		return nil, errors.New("AUTHORIZED_SUBJECTS must contain at least one namespace:serviceaccount entry")
	}
	subjects := make([]AuthorizedSubject, 0, len(entries))
	seen := make(map[AuthorizedSubject]struct{}, len(entries))
	for _, entry := range entries {
		ns, sa, ok := strings.Cut(entry, ":")
		ns = strings.TrimSpace(ns)
		sa = strings.TrimSpace(sa)
		if !ok || ns == "" || sa == "" || strings.Contains(sa, ":") || strings.ContainsAny(ns+sa, "*? \t\n/") {
			return nil, fmt.Errorf("AUTHORIZED_SUBJECTS invalid entry %q: expected strict <namespace>:<serviceaccount>", entry)
		}
		subj := AuthorizedSubject{Namespace: ns, ServiceAccount: sa}
		if _, exists := seen[subj]; exists {
			continue
		}
		seen[subj] = struct{}{}
		subjects = append(subjects, subj)
	}
	return subjects, nil
}

// LabelKey returns a label key prefixed with the configured DomainPrefix.
func (c *Config) LabelKey(suffix string) string {
	return LabelKey(c.DomainPrefix, suffix)
}

// AnnotationKey returns an annotation key prefixed with the configured DomainPrefix.
func (c *Config) AnnotationKey(suffix string) string {
	return AnnotationKey(c.DomainPrefix, suffix)
}

// AllDomainLabelKeys returns the primary and legacy label keys for suffix.
func (c *Config) AllDomainLabelKeys(suffix string) []string {
	return AllDomainLabelKeys(c.DomainPrefix, c.LegacyDomainPrefixes, suffix)
}

// EffectiveBlockedTargetNamespaces returns the deduplicated list of blocked
// target namespaces, always enforcing kube-system and POD_NAMESPACE.
func (c *Config) EffectiveBlockedTargetNamespaces() []string {
	result := make([]string, 0, len(c.BlockedTargetNamespaces)+2)
	add := func(ns string) {
		ns = strings.TrimSpace(ns)
		if ns == "" || slices.Contains(result, ns) {
			return
		}
		result = append(result, ns)
	}
	add("kube-system")
	add(c.PodNamespace)
	for _, ns := range c.BlockedTargetNamespaces {
		add(ns)
	}
	return result
}

// IsAuthorizedSubject reports whether (namespace, serviceAccount) is in the
// deployer-configured AUTHORIZED_SUBJECTS allowlist.
func (c *Config) IsAuthorizedSubject(namespace, serviceAccount string) bool {
	return slices.Contains(c.AuthorizedSubjects, AuthorizedSubject{
		Namespace:      namespace,
		ServiceAccount: serviceAccount,
	})
}

// HasHumanNotifier reports whether at least one external human notification
// channel is configured.
func (c *Config) HasHumanNotifier() bool {
	return c.WebhookURL != "" ||
		(c.NtfyURL != "" && c.NtfyTopic != "") ||
		(c.MatrixHomeserverURL != "" && c.MatrixRoomID != "" && c.MatrixAccessToken.IsSet()) ||
		(c.DiscordBotToken.IsSet() && c.DiscordChannelID != "") ||
		(c.TelegramBotToken.IsSet() && c.TelegramChatID != "") ||
		(c.PushoverAPIToken.IsSet() && c.PushoverUserKey.IsSet())
}

// EffectiveLLMErrorFallback returns ask-human only when configured AND at least
// one human notification provider is configured; otherwise it fails closed to deny.
func (c *Config) EffectiveLLMErrorFallback() LLMErrorFallback {
	if c.LLMErrorFallback == LLMErrorFallbackAskHuman && c.HasHumanNotifier() {
		return LLMErrorFallbackAskHuman
	}
	return LLMErrorFallbackDeny
}

// EffectivePromptTrustMinForAutoAllow returns PromptTrustMinUnverified ONLY
// when explicitly configured; nil, empty, or unrecognized values fail closed
// to PromptTrustMinVerified (ADR 0018).
func (c *Config) EffectivePromptTrustMinForAutoAllow() PromptTrustMin {
	if c != nil && c.PromptTrustMinForAutoAllow == PromptTrustMinUnverified {
		return PromptTrustMinUnverified
	}
	return PromptTrustMinVerified
}

// RequiresHumanForFQDN reports whether host matches any configured
// REQUIRE_HUMAN_FQDN_PATTERNS entry (where bare "*"/"**" matches all FQDNs).
func (c *Config) RequiresHumanForFQDN(host string) bool {
	if c == nil {
		return false
	}
	for _, rawPattern := range c.RequireHumanFQDNPatterns {
		if MatchesRequireHumanFQDNPattern(host, rawPattern) {
			return true
		}
	}
	return false
}

// RequiresHumanForPort reports whether port is listed in REQUIRE_HUMAN_PORTS.
func (c *Config) RequiresHumanForPort(port int32) bool {
	return c != nil && slices.Contains(c.RequireHumanPorts, port)
}

// ResolveLLMSecurityPosture returns the operator security posture text from
// LLMSecurityPostureFile (if configured) or LLMSecurityPosture. File reads
// verify regular-file status before and after open and cap reads at 64 KiB.
func (c *Config) ResolveLLMSecurityPosture() (string, error) {
	trimmed := strings.TrimSpace(c.LLMSecurityPostureFile)
	if trimmed != "" {
		info, err := os.Stat(trimmed)
		if err != nil {
			return "", fmt.Errorf("stat LLM_SECURITY_POSTURE_FILE: %w", err)
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("LLM_SECURITY_POSTURE_FILE must be a regular file")
		}
		f, err := os.Open(trimmed)
		if err != nil {
			return "", fmt.Errorf("open LLM_SECURITY_POSTURE_FILE: %w", err)
		}
		defer func() {
			_ = f.Close()
		}()
		finfo, err := f.Stat()
		if err != nil {
			return "", fmt.Errorf("stat open LLM_SECURITY_POSTURE_FILE: %w", err)
		}
		if !finfo.Mode().IsRegular() {
			return "", errors.New("LLM_SECURITY_POSTURE_FILE must be a regular file")
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxLLMSecurityPostureBytes+1))
		if err != nil {
			return "", fmt.Errorf("read LLM_SECURITY_POSTURE_FILE: %w", err)
		}
		if len(raw) > maxLLMSecurityPostureBytes {
			return "", fmt.Errorf("LLM_SECURITY_POSTURE_FILE exceeds maximum size of %d bytes", maxLLMSecurityPostureBytes)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return strings.TrimSpace(c.LLMSecurityPosture), nil
}

// LogValue implements slog.LogValuer, emitting structured configuration fields
// while guaranteeing every credential field is redacted.
func (c *Config) LogValue() slog.Value {
	if c == nil {
		return slog.StringValue("<nil>")
	}
	return slog.GroupValue(
		slog.String("domain_prefix", c.DomainPrefix),
		slog.Any("legacy_domain_prefixes", c.LegacyDomainPrefixes),
		slog.String("log_level", c.LogLevel),
		slog.String("pod_namespace", c.PodNamespace),
		slog.String("pod_name", c.PodName),
		slog.String("service_account_name", c.ServiceAccountName),
		slog.String("mcp_listen_addr", c.MCPListenAddr),
		slog.String("webhook_listen_addr", c.WebhookListenAddr),
		slog.String("peer_listen_addr", c.PeerListenAddr),
		slog.String("peer_token_path", c.PeerTokenPath),
		slog.String("peer_headless_service", c.PeerHeadlessService),
		slog.String("public_base_url", c.PublicBaseURL),
		slog.Bool("leader_election_enabled", c.LeaderElectionEnabled),
		slog.String("network_policy_kind", string(c.NetworkPolicyKind)),
		slog.String("cilium_dns_rule_mode", string(c.CiliumDNSRuleMode)),
		slog.String("cnp_api_version", string(c.CNPAPIVersion)),
		slog.String("cnp_tier", c.CNPTier),
		slog.Int("cnp_priority", int(c.CNPPriority)),
		slog.Any("allowed_audiences", c.AllowedAudiences),
		slog.Int("authorized_subjects_count", len(c.AuthorizedSubjects)),
		slog.Int64("token_expiration_seconds", c.TokenExpirationSeconds),
		slog.Duration("attestation_ttl", c.AttestationTTL),
		slog.Any("require_human_fqdn_patterns", c.RequireHumanFQDNPatterns),
		slog.Any("require_human_ports", c.RequireHumanPorts),
		slog.Bool("require_human_pod_destinations", c.RequireHumanPodDestinations),
		slog.String("validity_mode", string(c.ValidityMode)),
		slog.Duration("default_grant_ttl", c.DefaultGrantTTL),
		slog.Duration("max_grant_ttl", c.MaxGrantTTL),
		slog.Duration("audit_retention", c.AuditRetention),
		slog.String("review_mode", string(c.ReviewMode)),
		slog.Duration("review_timeout", c.ReviewTimeout),
		slog.Int("deny_reason_presets_count", len(c.DenyReasonPresets)),
		slog.String("llm_api_mode", string(c.LLMAPIMode)),
		slog.String("llm_base_url", c.LLMBaseURL),
		slog.Bool("llm_allow_insecure_http", c.LLMAllowInsecureHTTP),
		slog.Any("llm_api_key", c.LLMAPIKey),
		slog.String("llm_model", c.LLMModel),
		slog.String("llm_error_fallback", string(c.LLMErrorFallback)),
		slog.String("prompt_trust_min_for_auto_allow", string(c.PromptTrustMinForAutoAllow)),
		slog.String("webhook_url", c.WebhookURL),
		slog.Any("webhook_secret", c.WebhookSecret),
		slog.String("ntfy_url", c.NtfyURL),
		slog.String("ntfy_topic", c.NtfyTopic),
		slog.Any("ntfy_token", c.NtfyToken),
		slog.Any("ntfy_password", c.NtfyPassword),
		slog.String("matrix_homeserver_url", c.MatrixHomeserverURL),
		slog.String("matrix_room_id", c.MatrixRoomID),
		slog.Any("matrix_access_token", c.MatrixAccessToken),
		slog.Any("discord_bot_token", c.DiscordBotToken),
		slog.String("discord_channel_id", c.DiscordChannelID),
		slog.Any("telegram_bot_token", c.TelegramBotToken),
		slog.String("telegram_chat_id", c.TelegramChatID),
		slog.Any("pushover_api_token", c.PushoverAPIToken),
		slog.Any("pushover_user_key", c.PushoverUserKey),
	)
}

// ValidateLLMBaseURL validates LLM_BASE_URL, requiring https:// unless
// allowInsecureHTTP is explicitly true (ADR 0018).
func ValidateLLMBaseURL(raw string, allowInsecureHTTP bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("LLM_BASE_URL must be a non-empty https:// URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return fmt.Errorf("LLM_BASE_URL %q must be a valid URL with host", raw)
	}
	if allowInsecureHTTP {
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("LLM_BASE_URL %q must use http:// or https://", raw)
		}
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("LLM_BASE_URL %q must use https:// (set LLM_ALLOW_INSECURE_HTTP=true to allow plaintext http://)", raw)
	}
	return nil
}

func validateHTTPURL(name, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s must be a non-empty http(s) URL", name)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s %q must be a valid http(s) URL with host", name, raw)
	}
	return nil
}

func cleanSlice(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
