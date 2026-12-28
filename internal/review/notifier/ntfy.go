package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
)

// NtfyProvider publishes review alerts to ntfy with 3 native action buttons:
// Approve (HTTP POST), Quick-Deny (HTTP POST using NtfyQuickDenyPresetIndex),
// and Review / Deny Reason... (view signed HTML review card).
type NtfyProvider struct {
	baseURL            string
	topic              string
	token              logging.Secret
	username           string
	password           logging.Secret
	quickDenyPresetIdx int
	httpClient         *http.Client
}

// NewNtfyProvider constructs an NtfyProvider from cfg.
func NewNtfyProvider(cfg *config.Config, opts ...Option) (*NtfyProvider, error) {
	if cfg == nil {
		return nil, errors.New("ntfy provider: config must not be nil")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.NtfyURL), "/")
	topic := strings.TrimSpace(cfg.NtfyTopic)
	if baseURL == "" || topic == "" {
		return nil, errors.New("ntfy provider: NTFY_URL and NTFY_TOPIC must be non-empty")
	}
	idx := cfg.NtfyQuickDenyPresetIndex
	if idx < 1 || idx > len(cfg.DenyReasonPresets) {
		return nil, fmt.Errorf("ntfy provider: NTFY_QUICK_DENY_PRESET_INDEX %d out of range 1..%d", idx, len(cfg.DenyReasonPresets))
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	return &NtfyProvider{
		baseURL:            baseURL,
		topic:              topic,
		token:              cfg.NtfyToken,
		username:           cfg.NtfyUsername,
		password:           cfg.NtfyPassword,
		quickDenyPresetIdx: idx,
		httpClient:         co.httpClient,
	}, nil
}

// Name returns the provider identifier.
func (p *NtfyProvider) Name() string { return "ntfy" }

type ntfyAction struct {
	Action  string            `json:"action"`
	Label   string            `json:"label"`
	URL     string            `json:"url"`
	Method  string            `json:"method,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Clear   bool              `json:"clear,omitempty"`
}

// Notify publishes the ntfy alert with native 3-button JSON Actions header.
func (p *NtfyProvider) Notify(ctx context.Context, alert Alert) error {
	if alert.NAR == nil {
		return errors.New("ntfy notify: nil NAR")
	}
	if alert.DecideAPIURL == "" || alert.ReviewCardURL == "" {
		return errors.New("ntfy notify: PUBLIC_BASE_URL (DecideAPIURL and ReviewCardURL) must be set")
	}

	approveBody, _ := json.Marshal(map[string]any{
		"action":   "allow",
		"reviewer": "ntfy",
	})
	denyBody, _ := json.Marshal(map[string]any{
		"action":       "deny",
		"reviewer":     "ntfy",
		"preset_index": p.quickDenyPresetIdx,
	})

	authHeaders := map[string]string{
		"Authorization": "Bearer " + alert.CallbackToken.Value(),
		"Content-Type":  "application/json",
	}

	actions := []ntfyAction{
		{
			Action:  "http",
			Label:   "Approve",
			URL:     alert.DecideAPIURL,
			Method:  http.MethodPost,
			Headers: authHeaders,
			Body:    string(approveBody),
			Clear:   true,
		},
		{
			Action:  "http",
			Label:   fmt.Sprintf("Deny (Preset #%d)", p.quickDenyPresetIdx),
			URL:     alert.DecideAPIURL,
			Method:  http.MethodPost,
			Headers: authHeaders,
			Body:    string(denyBody),
			Clear:   true,
		},
		{
			Action: "view",
			Label:  "Review / Deny Reason...",
			URL:    alert.ReviewCardURL,
			Clear:  false,
		},
	}

	actionsJSON, err := json.Marshal(actions)
	if err != nil {
		return fmt.Errorf("marshal ntfy actions: %w", err)
	}

	endpoint := p.baseURL + "/" + url.PathEscape(p.topic)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(formatAlertSummary(alert)))
	if err != nil {
		return fmt.Errorf("build ntfy request: %w", err)
	}

	title := sanitizeHeaderValue(fmt.Sprintf("KariNoKagi: %s/%s requests egress", alert.NAR.Namespace, alert.NAR.Spec.SourcePod.Name))
	req.Header.Set("Title", title)
	req.Header.Set("Priority", "high")
	req.Header.Set("Tags", "shield,key")
	req.Header.Set("Actions", string(actionsJSON))
	req.Header.Set("User-Agent", defaultUserAgent)

	if p.token.IsSet() {
		req.Header.Set("Authorization", "Bearer "+p.token.Value())
	} else if p.username != "" || p.password.IsSet() {
		req.SetBasicAuth(p.username, p.password.Value())
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return scrubURLError("ntfy POST failed", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = readBounded(resp.Body)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("ntfy returned HTTP %d", resp.StatusCode)
	}
	return nil
}
