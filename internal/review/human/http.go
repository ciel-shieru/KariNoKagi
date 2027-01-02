package human

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
)

const (
	maxDecideBodyBytes = 64 << 10 // 64 KiB

	reviewCSPHeader = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

// RegisterRoutes registers the human review HTML card and decision callback
// endpoints on mux using Go 1.22+ method/path patterns.
func (c *Coordinator) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /review/{namespace}/{narName}", c.HandleReviewCard)
	mux.HandleFunc("POST /api/v1/reviews/{namespace}/{narName}/decide", c.HandleDecide)
}

func setStrictSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", reviewCSPHeader)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

type presetView struct {
	Index int
	Text  string
}

type ttlOption struct {
	Value string
	Label string
}

type reviewCardData struct {
	Namespace           string
	Name                string
	DecideActionURL     string
	Token               string
	SourcePod           string
	ServiceAccount      string
	PodID               string
	SessionID           string
	PolicyKind          string
	ValidityMode        string
	RequestedDuration   string
	ExpiresAtUTC        string
	Destinations        string
	Ports               string
	PromptHeading       string
	UserPrompt          string
	HasUserPrompt       bool
	AgentJustification  string
	LLMEscalationReason string
	Presets             []presetView
	TTLOptions          []ttlOption
}

func promptHeading(hasPrompt bool, trust attest.PromptTrust) string {
	if !hasPrompt {
		return "Captured User Prompt (Not Available)"
	}
	if trust == attest.PromptTrustVerified {
		return "Captured User Prompt (Verified)"
	}
	return "Captured User Prompt (Unverified — In-Pod Hook)"
}

type resultPageData struct {
	Title   string
	Status  string
	Message string
	Detail  string
}

// HandleReviewCard serves GET /review/{namespace}/{narName}?token=...
// It NEVER mutates state (link-scanner safe) and auto-escapes all values via html/template.
func (c *Coordinator) HandleReviewCard(w http.ResponseWriter, r *http.Request) {
	setStrictSecurityHeaders(w)

	namespace := strings.TrimSpace(r.PathValue("namespace"))
	narName := strings.TrimSpace(r.PathValue("narName"))
	token := r.URL.Query().Get("token")
	if namespace == "" || narName == "" || token == "" {
		c.renderStatusPage(w, http.StatusForbidden, "Access Denied", "Invalid or missing review token.", "")
		return
	}

	var nar v1alpha1.NetworkAccessRequest
	key := client.ObjectKey{Namespace: namespace, Name: narName}
	if err := c.client.Get(r.Context(), key, &nar); err != nil {
		if apierrors.IsNotFound(err) {
			c.renderStatusPage(w, http.StatusNotFound, "Request Not Found", "This network access request does not exist.", "")
			return
		}
		c.logger.Error("failed to fetch NAR for review card",
			slog.String("namespace", namespace),
			slog.String("request_name", narName),
			slog.String("error", err.Error()),
		)
		c.renderStatusPage(w, http.StatusInternalServerError, "Internal Error", "Unable to load review request.", "")
		return
	}

	now := c.now().UTC()
	if err := VerifyCallbackToken(&nar, token, now, c.cfg.ReviewTimeout); err != nil {
		switch {
		case errors.Is(err, ErrAlreadyDecided):
			c.renderStatusPage(w, http.StatusConflict, "Already Decided",
				"This network access request is no longer pending review.", "")
		case errors.Is(err, ErrReviewExpired):
			c.renderStatusPage(w, http.StatusGone, "Review Expired",
				"The human review window for this request has expired.", "")
		default:
			c.renderStatusPage(w, http.StatusForbidden, "Access Denied",
				"Invalid or missing review token.", "")
		}
		return
	}

	var (
		userPrompt  string
		promptTrust attest.PromptTrust
		hasPrompt   bool
	)
	if c.prompts != nil {
		if trustProvider, ok := c.prompts.(PromptTrustProvider); ok {
			userPrompt, promptTrust, hasPrompt = trustProvider.FetchPromptWithTrust(r.Context(), nar.UID)
		} else {
			userPrompt, hasPrompt = c.prompts.FetchPrompt(r.Context(), nar.UID)
			promptTrust = attest.PromptTrustUnverified
		}
		if hasPrompt && attest.HasVisiblePromptContent(userPrompt) {
			userPrompt = strings.TrimSpace(userPrompt)
		} else {
			userPrompt = ""
			hasPrompt = false
		}
	}

	presets := make([]presetView, 0, len(c.cfg.DenyReasonPresets))
	for i, text := range c.cfg.DenyReasonPresets {
		presets = append(presets, presetView{Index: i + 1, Text: text})
	}

	reqDur := ""
	if nar.Spec.RequestedDuration != nil && nar.Spec.RequestedDuration.Duration > 0 {
		reqDur = nar.Spec.RequestedDuration.Duration.String()
	}

	data := reviewCardData{
		Namespace:           nar.Namespace,
		Name:                nar.Name,
		DecideActionURL:     fmt.Sprintf("/api/v1/reviews/%s/%s/decide", url.PathEscape(nar.Namespace), url.PathEscape(nar.Name)),
		Token:               token,
		SourcePod:           nar.Spec.SourcePod.Name,
		ServiceAccount:      nar.Spec.SourcePod.ServiceAccount,
		PodID:               nar.Spec.SourcePod.PodID,
		SessionID:           nar.Spec.SourcePod.SessionID,
		PolicyKind:          string(nar.Spec.PolicyKind),
		ValidityMode:        string(nar.Spec.ValidityMode),
		RequestedDuration:   reqDur,
		ExpiresAtUTC:        nar.CreationTimestamp.Time.Add(c.cfg.ReviewTimeout).UTC().Format(time.RFC3339),
		Destinations:        FormatDestination(nar.Spec.Destination),
		Ports:               FormatPorts(nar.Spec.Ports),
		PromptHeading:       promptHeading(hasPrompt, promptTrust),
		UserPrompt:          userPrompt,
		HasUserPrompt:       hasPrompt,
		AgentJustification:  nar.Spec.Justification,
		LLMEscalationReason: nar.Status.LLMEscalationReason,
		Presets:             presets,
		TTLOptions:          c.buildTTLOptions(&nar),
	}

	var buf bytes.Buffer
	if err := reviewCardTmpl.Execute(&buf, data); err != nil {
		c.logger.Error("render review card template failed",
			slog.String("namespace", namespace),
			slog.String("request_name", narName),
			slog.String("error", err.Error()),
		)
		c.renderStatusPage(w, http.StatusInternalServerError, "Internal Error", "Failed to render review card.", "")
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// HandleDecide serves POST /api/v1/reviews/{namespace}/{narName}/decide for
// both HTML review card form submissions and JSON API callbacks (ntfy/webhook).
func (c *Coordinator) HandleDecide(w http.ResponseWriter, r *http.Request) {
	setStrictSecurityHeaders(w)

	namespace := strings.TrimSpace(r.PathValue("namespace"))
	narName := strings.TrimSpace(r.PathValue("narName"))
	if namespace == "" || narName == "" {
		writeDecideError(w, false, http.StatusBadRequest, "missing namespace or request name")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxDecideBodyBytes)

	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	wantJSON := mediaType == "application/json" || strings.Contains(r.Header.Get("Accept"), "application/json")

	bearerToken := extractBearerToken(r.Header.Get("Authorization"))

	var (
		rawToken string
		decReq   DecisionRequest
		parseErr error
	)

	switch mediaType {
	case "application/json":
		rawToken, decReq, parseErr = parseJSONDecideRequest(r.Body, bearerToken)
	case "application/x-www-form-urlencoded", "":
		rawToken, decReq, parseErr = parseFormDecideRequest(r, bearerToken)
	default:
		writeDecideError(w, wantJSON, http.StatusUnsupportedMediaType, "unsupported Content-Type")
		return
	}
	if parseErr != nil {
		var maxErr *http.MaxBytesError
		if errors.As(parseErr, &maxErr) {
			writeDecideError(w, wantJSON, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeDecideError(w, wantJSON, http.StatusBadRequest, parseErr.Error())
		return
	}

	if rawToken == "" {
		writeDecideError(w, wantJSON, http.StatusForbidden, ErrInvalidToken.Error())
		return
	}

	updated, err := c.RecordDecisionWithToken(r.Context(), client.ObjectKey{Namespace: namespace, Name: narName}, rawToken, decReq)
	if err != nil {
		status := mapDecisionErrorStatus(err)
		writeDecideError(w, wantJSON, status, err.Error())
		return
	}

	if wantJSON {
		resp := map[string]any{
			"request_id":      updated.Name,
			"namespace":       updated.Namespace,
			"phase":           updated.Status.Phase,
			"reviewer":        updated.Status.Reviewer,
			"decision_reason": updated.Status.DecisionReason,
		}
		if updated.Status.ExpiresAt != nil {
			resp["expires_at"] = updated.Status.ExpiresAt.Time.UTC().Format(time.RFC3339)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	detail := updated.Status.DecisionReason
	if updated.Status.ExpiresAt != nil {
		detail = fmt.Sprintf("%s (expires at %s)", detail, updated.Status.ExpiresAt.Time.UTC().Format(time.RFC3339))
	}
	c.renderStatusPage(w, http.StatusOK,
		fmt.Sprintf("Decision Recorded: %s", updated.Status.Phase),
		fmt.Sprintf("Request %s/%s was marked %s by %s.", updated.Namespace, updated.Name, updated.Status.Phase, updated.Status.Reviewer),
		detail,
	)
}

func parseJSONDecideRequest(body io.Reader, bearerToken string) (string, DecisionRequest, error) {
	var payload struct {
		Action       string `json:"action"`
		Token        string `json:"token,omitempty"`
		Reviewer     string `json:"reviewer,omitempty"`
		PresetIndex  int    `json:"preset_index,omitempty"`
		UseCustom    bool   `json:"use_custom,omitempty"`
		Reason       string `json:"reason,omitempty"`
		CustomReason string `json:"custom_reason,omitempty"`
		TTL          string `json:"ttl,omitempty"`
	}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return "", DecisionRequest{}, fmt.Errorf("invalid JSON payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", DecisionRequest{}, errors.New("unexpected trailing JSON content")
	}

	token := bearerToken
	if token == "" {
		token = strings.TrimSpace(payload.Token)
	}

	var overrideTTL time.Duration
	if ttlStr := strings.TrimSpace(payload.TTL); ttlStr != "" {
		d, err := time.ParseDuration(ttlStr)
		if err != nil || d <= 0 {
			return "", DecisionRequest{}, ErrInvalidOverrideTTL
		}
		overrideTTL = d
	}

	reviewer := strings.TrimSpace(payload.Reviewer)
	if reviewer == "" {
		reviewer = "webhook"
	}

	custom := payload.CustomReason
	if strings.TrimSpace(custom) == "" {
		custom = payload.Reason
	}

	return token, DecisionRequest{
		Action:       Action(strings.ToLower(strings.TrimSpace(payload.Action))),
		Reviewer:     reviewer,
		PresetIndex:  payload.PresetIndex,
		UseCustom:    payload.UseCustom,
		CustomReason: custom,
		OverrideTTL:  overrideTTL,
	}, nil
}

func parseFormDecideRequest(r *http.Request, bearerToken string) (string, DecisionRequest, error) {
	if err := r.ParseForm(); err != nil {
		return "", DecisionRequest{}, fmt.Errorf("invalid form submission: %w", err)
	}
	// Strictly read from POST form body (PostForm), NEVER URL query parameters.
	form := r.PostForm

	token := bearerToken
	if token == "" {
		token = strings.TrimSpace(form.Get("token"))
	}

	reviewer := strings.TrimSpace(form.Get("reviewer"))
	if reviewer == "" {
		reviewer = "web"
	}

	var overrideTTL time.Duration
	if ttlStr := strings.TrimSpace(form.Get("ttl")); ttlStr != "" {
		d, err := time.ParseDuration(ttlStr)
		if err != nil || d <= 0 {
			return "", DecisionRequest{}, ErrInvalidOverrideTTL
		}
		overrideTTL = d
	}

	var (
		presetIdx int
		useCustom bool
	)
	presetVal := strings.TrimSpace(form.Get("deny_preset"))
	switch presetVal {
	case "":
		// Allow empty preset if custom_reason is supplied or action is allow.
	case "custom":
		useCustom = true
	default:
		idx, err := strconv.Atoi(presetVal)
		if err != nil || idx < 1 {
			return "", DecisionRequest{}, ErrInvalidPresetIndex
		}
		presetIdx = idx
	}

	return token, DecisionRequest{
		Action:       Action(strings.ToLower(strings.TrimSpace(form.Get("action")))),
		Reviewer:     reviewer,
		PresetIndex:  presetIdx,
		UseCustom:    useCustom,
		CustomReason: form.Get("custom_reason"),
		OverrideTTL:  overrideTTL,
	}, nil
}

func extractBearerToken(authHeader string) string {
	scheme, token, ok := strings.Cut(strings.TrimSpace(authHeader), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

func mapDecisionErrorStatus(err error) int {
	switch {
	case errors.Is(err, ErrInvalidToken):
		return http.StatusForbidden
	case errors.Is(err, ErrRequestNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrAlreadyDecided):
		return http.StatusConflict
	case errors.Is(err, ErrReviewExpired):
		return http.StatusGone
	case errors.Is(err, ErrInvalidAction),
		errors.Is(err, ErrInvalidReviewer),
		errors.Is(err, ErrInvalidPresetIndex),
		errors.Is(err, ErrEmptyCustomReason),
		errors.Is(err, ErrMissingDenyReason),
		errors.Is(err, ErrAmbiguousDenyReason),
		errors.Is(err, ErrInvalidOverrideTTL):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

func writeDecideError(w http.ResponseWriter, wantJSON bool, status int, msg string) {
	if wantJSON {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}
	var buf bytes.Buffer
	_ = resultPageTmpl.Execute(&buf, resultPageData{
		Title:   http.StatusText(status),
		Status:  http.StatusText(status),
		Message: msg,
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (c *Coordinator) renderStatusPage(w http.ResponseWriter, status int, title, message, detail string) {
	var buf bytes.Buffer
	_ = resultPageTmpl.Execute(&buf, resultPageData{
		Title:   title,
		Status:  http.StatusText(status),
		Message: message,
		Detail:  detail,
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (c *Coordinator) buildTTLOptions(nar *v1alpha1.NetworkAccessRequest) []ttlOption {
	defaultTTL := c.computeEffectiveTTL(nar, 0)
	opts := []ttlOption{
		{Value: "", Label: fmt.Sprintf("Default (%s)", defaultTTL)},
	}
	candidates := []time.Duration{
		5 * time.Minute,
		10 * time.Minute,
		15 * time.Minute,
		30 * time.Minute,
		time.Hour,
		2 * time.Hour,
	}
	seen := map[time.Duration]bool{}
	for _, d := range candidates {
		if d > c.cfg.MaxGrantTTL || seen[d] {
			continue
		}
		seen[d] = true
		opts = append(opts, ttlOption{Value: d.String(), Label: d.String()})
	}
	if !seen[c.cfg.MaxGrantTTL] {
		opts = append(opts, ttlOption{Value: c.cfg.MaxGrantTTL.String(), Label: fmt.Sprintf("%s (max)", c.cfg.MaxGrantTTL)})
	}
	return opts
}

var reviewCardTmpl = template.Must(template.New("review_card").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>KariNoKagi Review — {{.Namespace}}/{{.Name}}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 16px; background: #0f172a; color: #e2e8f0; line-height: 1.5; }
  .card { max-width: 680px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; }
  h1 { margin: 0 0 8px; font-size: 1.25rem; color: #f8fafc; }
  .meta { font-size: 0.9rem; color: #cbd5e1; margin-bottom: 16px; }
  .section { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
  .section h2 { margin: 0 0 6px; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.04em; color: #94a3b8; }
  .prompt { border-color: #38bdf8; }
  .warn { border-color: #f59e0b; }
  pre { margin: 0; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.9rem; }
  .actions { margin-top: 16px; display: grid; gap: 16px; }
  .panel { border: 1px solid #334155; border-radius: 8px; padding: 14px; background: #0f172a; }
  label.radio { display: block; margin: 8px 0; cursor: pointer; }
  select, textarea { width: 100%; box-sizing: border-box; margin-top: 6px; padding: 8px; border-radius: 6px; border: 1px solid #475569; background: #1e293b; color: #f8fafc; font-size: 0.95rem; }
  button { width: 100%; margin-top: 12px; padding: 12px; border: 0; border-radius: 8px; font-size: 1rem; font-weight: 600; cursor: pointer; }
  .approve { background: #16a34a; color: #ffffff; }
  .deny { background: #dc2626; color: #ffffff; }
</style>
</head>
<body>
<main class="card">
  <h1>KariNoKagi Network Access Review</h1>
  <div class="meta">
    Request: <strong>{{.Namespace}}/{{.Name}}</strong><br>
    Source Pod: <strong>{{.SourcePod}}</strong> (SA: {{.ServiceAccount}}, PodID: {{.PodID}}){{if .SessionID}} · Session: {{.SessionID}}{{end}}<br>
    Backend: {{.PolicyKind}} · Validity: {{.ValidityMode}}{{if .RequestedDuration}} (requested {{.RequestedDuration}}){{end}}<br>
    Review Deadline (UTC): {{.ExpiresAtUTC}}
  </div>

  <div class="section">
    <h2>Requested Egress</h2>
    <pre>{{.Destinations}}
Ports: {{.Ports}}</pre>
  </div>

  <div class="section prompt">
    <h2>{{.PromptHeading}}</h2>
    {{if .HasUserPrompt}}<pre>{{.UserPrompt}}</pre>{{else}}<pre>(not available)</pre>{{end}}
  </div>

  <div class="section">
    <h2>Agent Justification (Untrusted)</h2>
    <pre>{{.AgentJustification}}</pre>
  </div>

  {{if .LLMEscalationReason}}
  <div class="section warn">
    <h2>LLM Escalation Note</h2>
    <pre>{{.LLMEscalationReason}}</pre>
  </div>
  {{end}}

  <div class="actions">
    <form method="POST" action="{{.DecideActionURL}}" class="panel">
      <input type="hidden" name="token" value="{{.Token}}">
      <input type="hidden" name="reviewer" value="web">
      <input type="hidden" name="action" value="allow">
      <label for="ttl"><strong>Approve Duration</strong></label>
      <select id="ttl" name="ttl">
        {{range .TTLOptions}}<option value="{{.Value}}">{{.Label}}</option>{{end}}
      </select>
      <button type="submit" class="approve">Approve</button>
    </form>

    <form method="POST" action="{{.DecideActionURL}}" class="panel">
      <input type="hidden" name="token" value="{{.Token}}">
      <input type="hidden" name="reviewer" value="web">
      <input type="hidden" name="action" value="deny">
      <strong>Deny Reason</strong>
      {{range .Presets}}
      <label class="radio">
        <input type="radio" name="deny_preset" value="{{.Index}}">
        {{.Index}}. {{.Text}}
      </label>
      {{end}}
      <label class="radio">
        <input type="radio" name="deny_preset" value="custom">
        Custom message...
      </label>
      <textarea name="custom_reason" rows="3" maxlength="2000" placeholder="Required when 'Custom message...' is selected (leave blank when selecting a numbered preset)"></textarea>
      <button type="submit" class="deny">Deny</button>
    </form>
  </div>
</main>
</body>
</html>`))

var resultPageTmpl = template.Must(template.New("result_page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>KariNoKagi — {{.Title}}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 24px; background: #0f172a; color: #e2e8f0; }
  .card { max-width: 560px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; }
  h1 { margin: 0 0 8px; font-size: 1.25rem; color: #f8fafc; }
  p { margin: 8px 0; color: #cbd5e1; }
</style>
</head>
<body>
<main class="card">
  <h1>{{.Title}}</h1>
  <p>{{.Message}}</p>
  {{if .Detail}}<p><strong>Reason:</strong> {{.Detail}}</p>{{end}}
</main>
</body>
</html>`))
