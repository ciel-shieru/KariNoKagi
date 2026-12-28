package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/human"
)

const (
	discordUserAgent = "DiscordBot (https://karinokagi.jjgadgets.tech, 1.0)"

	// Discord Gateway opcodes.
	discordOpDispatch            = 0
	discordOpHeartbeat           = 1
	discordOpIdentify            = 2
	discordOpResume              = 6
	discordOpReconnect           = 7
	discordOpInvalidSession      = 9
	discordOpHello               = 10
	discordOpHeartbeatACK        = 11
	discordMaxSelectMenuOptions  = 25
	discordInteractionComponent  = 3
	discordInteractionModalSub   = 5
	discordCallbackChannelMsg    = 4
	discordCallbackUpdateMessage = 7
	discordCallbackModal         = 9
	discordFlagEphemeral         = 64
	discordHelloTimeout          = 15 * time.Second
)

type discordTrackedMsg struct {
	key         client.ObjectKey
	messageID   string
	presetCount int
	expiresAt   time.Time
}

// DiscordProvider posts REST v10 embeds with [Approve] Button + Deny String
// Select Menu (with "Custom message..." opening a native Modal) and runs a
// leader-elected outbound Gateway v10 WebSocket client via github.com/coder/websocket.
type DiscordProvider struct {
	apiBaseURL       string
	gatewayOverride  string
	botToken         logging.Secret
	channelID        string
	allowedUserIDs   []string
	allowedRoleIDs   []string
	presets          []string
	recorder         DecisionRecorder
	httpClient       *http.Client
	logger           *slog.Logger
	reconnectBackoff time.Duration

	mu           sync.Mutex
	uidToTracked map[types.UID]discordTrackedMsg

	// Gateway resume state protected by gwMu.
	gwMu             sync.Mutex
	sessionID        string
	resumeGatewayURL string
	lastSeq          int64
	hasSeq           bool
}

// NewDiscordProvider constructs a DiscordProvider from cfg.
func NewDiscordProvider(cfg *config.Config, recorder DecisionRecorder, opts ...Option) (*DiscordProvider, error) {
	if cfg == nil {
		return nil, errors.New("discord provider: config must not be nil")
	}
	if !cfg.DiscordBotToken.IsSet() || strings.TrimSpace(cfg.DiscordChannelID) == "" {
		return nil, errors.New("discord provider: DISCORD_BOT_TOKEN and DISCORD_CHANNEL_ID are required")
	}
	if len(cfg.DiscordAllowedUserIDs) == 0 && len(cfg.DiscordAllowedRoleIDs) == 0 {
		return nil, errors.New("discord provider: DISCORD_ALLOWED_USER_IDS or DISCORD_ALLOWED_ROLE_IDS must be non-empty")
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	users := make([]string, len(cfg.DiscordAllowedUserIDs))
	copy(users, cfg.DiscordAllowedUserIDs)
	roles := make([]string, len(cfg.DiscordAllowedRoleIDs))
	copy(roles, cfg.DiscordAllowedRoleIDs)

	return &DiscordProvider{
		apiBaseURL:       co.discordAPIBaseURL,
		gatewayOverride:  co.discordGatewayURL,
		botToken:         cfg.DiscordBotToken,
		channelID:        strings.TrimSpace(cfg.DiscordChannelID),
		allowedUserIDs:   users,
		allowedRoleIDs:   roles,
		presets:          cfg.DenyReasonPresets,
		recorder:         recorder,
		httpClient:       co.httpClient,
		logger:           co.logger,
		reconnectBackoff: co.discordReconnectBackoff,
		uidToTracked:     make(map[types.UID]discordTrackedMsg),
	}, nil
}

// Name returns the provider identifier.
func (p *DiscordProvider) Name() string { return "discord" }

// Notify posts a Discord Embed with an [Approve] button and a String Select
// Menu containing all deny reason presets plus "Custom message..." last.
func (p *DiscordProvider) Notify(ctx context.Context, alert Alert) error {
	if alert.NAR == nil {
		return errors.New("discord notify: nil NAR")
	}
	nar := alert.NAR
	uid := string(nar.UID)
	if uid == "" {
		uid = nar.Namespace + "/" + nar.Name
	}

	presets := effectivePresets(alert, p.presets)
	maxPresets := min(len(presets), discordMaxSelectMenuOptions-1)
	options := make([]map[string]any, 0, maxPresets+1)
	for i := range maxPresets {
		options = append(options, map[string]any{
			"label":       truncateRunes(fmt.Sprintf("%d. %s", i+1, presets[i]), 100),
			"value":       fmt.Sprintf("preset:%d", i+1),
			"description": truncateRunes(presets[i], 100),
		})
	}
	options = append(options, map[string]any{
		"label":       customMessageLabel,
		"value":       "custom",
		"description": "Enter a custom denial reason in a modal",
	})

	fields := []map[string]any{
		{"name": "Request", "value": fmt.Sprintf("`%s/%s`", nar.Namespace, nar.Name), "inline": true},
		{"name": "Source Pod", "value": fmt.Sprintf("`%s` (SA: `%s`)", nar.Spec.SourcePod.Name, nar.Spec.SourcePod.ServiceAccount), "inline": true},
		{"name": "Validity", "value": string(nar.Spec.ValidityMode), "inline": true},
		{"name": "Destinations", "value": truncateRunes(human.FormatDestination(nar.Spec.Destination), 1024), "inline": false},
		{"name": "Ports", "value": truncateRunes(human.FormatPorts(nar.Spec.Ports), 1024), "inline": true},
		{"name": "Agent Justification (Untrusted)", "value": truncateRunes(nar.Spec.Justification, 1024), "inline": false},
	}
	if esc := strings.TrimSpace(nar.Status.LLMEscalationReason); esc != "" {
		fields = append(fields, map[string]any{
			"name":   "LLM Escalation Note",
			"value":  truncateRunes(esc, 1024),
			"inline": false,
		})
	}
	if !alert.ExpiresAt.IsZero() {
		fields = append(fields, map[string]any{
			"name":   "Review Deadline",
			"value":  fmt.Sprintf("<t:%d:R>", alert.ExpiresAt.Unix()),
			"inline": true,
		})
	}

	payload := map[string]any{
		"embeds": []map[string]any{
			{
				"title":  "KariNoKagi Network Access Review",
				"color":  0xF59E0B,
				"fields": fields,
			},
		},
		"components": []map[string]any{
			{
				"type": 1, // Action Row
				"components": []map[string]any{
					{
						"type":      2, // Button
						"style":     3, // Success (green)
						"label":     "Approve",
						"custom_id": "knk:allow:" + uid,
					},
				},
			},
			{
				"type": 1, // Action Row
				"components": []map[string]any{
					{
						"type":        3, // String Select
						"custom_id":   "knk:deny_select:" + uid,
						"placeholder": "Deny with reason...",
						"min_values":  1,
						"max_values":  1,
						"options":     options,
					},
				},
			},
		},
	}

	var resp struct {
		ID string `json:"id"`
	}
	path := fmt.Sprintf("/channels/%s/messages", url.PathEscape(p.channelID))
	if err := p.doREST(ctx, http.MethodPost, path, payload, &resp); err != nil {
		return err
	}

	p.mu.Lock()
	p.pruneExpiredLocked(time.Now().UTC())
	p.uidToTracked[types.UID(uid)] = discordTrackedMsg{
		key:         client.ObjectKey{Namespace: nar.Namespace, Name: nar.Name},
		messageID:   resp.ID,
		presetCount: maxPresets,
		expiresAt:   alert.ExpiresAt,
	}
	p.mu.Unlock()
	return nil
}

// UpdateOnDecision patches the original Discord message to show the final
// decision and strip interactive components.
func (p *DiscordProvider) UpdateOnDecision(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) error {
	if nar == nil {
		return nil
	}
	p.mu.Lock()
	tracked, ok := p.uidToTracked[nar.UID]
	delete(p.uidToTracked, nar.UID)
	p.mu.Unlock()

	if !ok || tracked.messageID == "" {
		return nil
	}

	color := 0xDC2626 // red
	if nar.Status.Phase == v1alpha1.PhaseApproved {
		color = 0x16A34A // green
	}
	payload := map[string]any{
		"embeds": []map[string]any{
			{
				"title":       fmt.Sprintf("KariNoKagi Review — %s", nar.Status.Phase),
				"color":       color,
				"description": fmt.Sprintf("Request `%s/%s` decided by `%s`.\n**Reason:** %s", nar.Namespace, nar.Name, nar.Status.Reviewer, truncateRunes(nar.Status.DecisionReason, 1000)),
			},
		},
		"components": []any{},
	}
	path := fmt.Sprintf("/channels/%s/messages/%s", url.PathEscape(p.channelID), url.PathEscape(tracked.messageID))
	return p.doREST(ctx, http.MethodPatch, path, payload, nil)
}

// Run runs the leader-elected outbound Discord Gateway v10 WebSocket consumer
// with Hello/Heartbeat/Identify/Resume/Reconnect backoff until ctx is canceled.
func (p *DiscordProvider) Run(ctx context.Context) error {
	if p.recorder == nil {
		return errors.New("discord consumer: DecisionRecorder must not be nil")
	}

	backoff := p.reconnectBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		established, err := p.runGatewaySession(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if established {
			backoff = p.reconnectBackoff
		}
		if err != nil {
			p.logger.Warn("discord gateway disconnected; reconnecting", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
			backoff = min(backoff*2, 30*time.Second)
		}
	}
}

func (p *DiscordProvider) resolveGatewayURL(ctx context.Context) (string, bool, error) {
	p.gwMu.Lock()
	canResume := p.sessionID != "" && p.resumeGatewayURL != ""
	resumeURL := p.resumeGatewayURL
	p.gwMu.Unlock()

	if canResume {
		return appendGatewayParams(resumeURL), true, nil
	}
	if p.gatewayOverride != "" {
		return appendGatewayParams(p.gatewayOverride), false, nil
	}
	var gw struct {
		URL string `json:"url"`
	}
	if err := p.doREST(ctx, http.MethodGet, "/gateway/bot", nil, &gw); err != nil {
		return "", false, fmt.Errorf("fetch discord gateway URL: %w", err)
	}
	if strings.TrimSpace(gw.URL) == "" {
		return "", false, errors.New("discord gateway/bot returned empty URL")
	}
	return appendGatewayParams(gw.URL), false, nil
}

func appendGatewayParams(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	if q.Get("v") == "" {
		q.Set("v", "10")
	}
	if q.Get("encoding") == "" {
		q.Set("encoding", "json")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// validateResumeGatewayURL enforces wss:// for resume URLs so DISCORD_BOT_TOKEN
// is never downgraded to cleartext; ws:// is permitted only when the initial
// gateway connection was already ws:// (e.g. local loopback tests).
func validateResumeGatewayURL(initialWSURL, candidate string) string {
	cand, err := url.Parse(strings.TrimSpace(candidate))
	if err != nil || cand.Host == "" {
		return ""
	}
	if cand.Scheme == "wss" {
		return cand.String()
	}
	if cand.Scheme == "ws" {
		initU, initErr := url.Parse(initialWSURL)
		if initErr == nil && initU.Scheme == "ws" {
			return cand.String()
		}
	}
	return ""
}

type gatewayPayload struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d,omitempty"`
	S  *int64          `json:"s,omitempty"`
	T  string          `json:"t,omitempty"`
}

func (p *DiscordProvider) runGatewaySession(ctx context.Context) (established bool, err error) {
	wsURL, canResume, err := p.resolveGatewayURL(ctx)
	if err != nil {
		return false, err
	}

	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: p.httpClient,
	})
	if err != nil {
		return false, scrubURLError("dial discord gateway failed", err)
	}
	conn.SetReadLimit(maxAPIResponseBytes)
	defer func() { _ = conn.CloseNow() }()

	sessCtx, cancelSess := context.WithCancel(ctx)
	defer cancelSess()

	var writeMu sync.Mutex
	writeJSON := func(v any) error {
		b, mErr := json.Marshal(v)
		if mErr != nil {
			return mErr
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.Write(sessCtx, websocket.MessageText, b)
	}

	// Read initial Opcode 10 Hello with a bounded 15s deadline.
	helloCtx, cancelHello := context.WithTimeout(sessCtx, discordHelloTimeout)
	_, helloRaw, err := conn.Read(helloCtx)
	cancelHello()
	if err != nil {
		return false, fmt.Errorf("read gateway hello: %w", err)
	}
	var helloFrame gatewayPayload
	if err := json.Unmarshal(helloRaw, &helloFrame); err != nil || helloFrame.Op != discordOpHello {
		return false, errors.New("discord gateway did not send valid Hello frame")
	}
	var helloData struct {
		HeartbeatInterval int `json:"heartbeat_interval"`
	}
	if err := json.Unmarshal(helloFrame.D, &helloData); err != nil || helloData.HeartbeatInterval <= 0 {
		return false, errors.New("discord gateway Hello missing heartbeat_interval")
	}

	// Start heartbeat goroutine with initial jitter per Discord Gateway spec.
	var acked atomic.Bool
	acked.Store(true)
	hbInterval := time.Duration(helloData.HeartbeatInterval) * time.Millisecond
	hbErrCh := make(chan error, 1)
	go func() {
		jitter := time.Duration(rand.Float64() * float64(hbInterval))
		if jitter <= 0 {
			jitter = time.Millisecond
		}
		initialTimer := time.NewTimer(jitter)
		defer initialTimer.Stop()

		select {
		case <-sessCtx.Done():
			return
		case <-initialTimer.C:
			acked.Store(false)
			if err := p.sendHeartbeat(writeJSON); err != nil {
				hbErrCh <- err
				cancelSess()
				return
			}
		}

		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				if !acked.Swap(false) {
					hbErrCh <- errors.New("discord gateway heartbeat ACK timeout")
					cancelSess()
					return
				}
				if err := p.sendHeartbeat(writeJSON); err != nil {
					hbErrCh <- err
					cancelSess()
					return
				}
			}
		}
	}()

	// Send Resume (Op 6) if we have session state, otherwise Identify (Op 2).
	if canResume {
		p.gwMu.Lock()
		sid := p.sessionID
		seq := p.lastSeq
		p.gwMu.Unlock()
		if err := writeJSON(map[string]any{
			"op": discordOpResume,
			"d": map[string]any{
				"token":      p.botToken.Value(),
				"session_id": sid,
				"seq":        seq,
			},
		}); err != nil {
			return false, fmt.Errorf("send gateway resume: %w", err)
		}
	} else {
		if err := writeJSON(map[string]any{
			"op": discordOpIdentify,
			"d": map[string]any{
				"token":   p.botToken.Value(),
				"intents": 0, // Interactions require zero privileged intents.
				"properties": map[string]string{
					"os":      "linux",
					"browser": "karinokagi",
					"device":  "karinokagi",
				},
			},
		}); err != nil {
			return false, fmt.Errorf("send gateway identify: %w", err)
		}
	}

	var interactionWG sync.WaitGroup
	defer interactionWG.Wait()

	for {
		_, rawMsg, err := conn.Read(sessCtx)
		if err != nil {
			select {
			case hbErr := <-hbErrCh:
				return established, hbErr
			default:
				return established, err
			}
		}

		var frame gatewayPayload
		if err := json.Unmarshal(rawMsg, &frame); err != nil {
			continue
		}
		if frame.S != nil {
			p.gwMu.Lock()
			p.lastSeq = *frame.S
			p.hasSeq = true
			p.gwMu.Unlock()
		}

		switch frame.Op {
		case discordOpHeartbeatACK:
			acked.Store(true)

		case discordOpHeartbeat:
			if err := p.sendHeartbeat(writeJSON); err != nil {
				return established, err
			}

		case discordOpReconnect:
			_ = conn.Close(websocket.StatusNormalClosure, "reconnect requested")
			return established, errors.New("gateway requested reconnect")

		case discordOpInvalidSession:
			var resumable bool
			_ = json.Unmarshal(frame.D, &resumable)
			if !resumable {
				p.gwMu.Lock()
				p.sessionID = ""
				p.resumeGatewayURL = ""
				p.lastSeq = 0
				p.hasSeq = false
				p.gwMu.Unlock()
			}
			_ = conn.Close(websocket.StatusNormalClosure, "invalid session")
			return established, errors.New("gateway invalid session")

		case discordOpDispatch:
			switch frame.T {
			case "READY":
				established = true
				var ready struct {
					SessionID        string `json:"session_id"`
					ResumeGatewayURL string `json:"resume_gateway_url"`
				}
				if err := json.Unmarshal(frame.D, &ready); err == nil {
					validResume := validateResumeGatewayURL(wsURL, ready.ResumeGatewayURL)
					p.gwMu.Lock()
					p.sessionID = ready.SessionID
					p.resumeGatewayURL = validResume
					p.gwMu.Unlock()
				}
			case "RESUMED":
				established = true
				p.logger.Info("discord gateway session resumed")
			case "INTERACTION_CREATE":
				payloadCopy := append([]byte(nil), frame.D...)
				interactionWG.Add(1)
				go func() {
					defer interactionWG.Done()
					p.handleInteraction(sessCtx, payloadCopy)
				}()
			}
		}
	}
}

func (p *DiscordProvider) sendHeartbeat(writeJSON func(any) error) error {
	p.gwMu.Lock()
	seq := p.lastSeq
	hasSeq := p.hasSeq
	p.gwMu.Unlock()
	var d any
	if hasSeq {
		d = seq
	}
	return writeJSON(map[string]any{
		"op": discordOpHeartbeat,
		"d":  d,
	})
}

type discordInteraction struct {
	ID        string `json:"id"`
	Token     string `json:"token"`
	Type      int    `json:"type"`
	ChannelID string `json:"channel_id"`
	Member    *struct {
		User  *struct{ ID string `json:"id"` } `json:"user"`
		Roles []string                         `json:"roles"`
	} `json:"member"`
	User *struct {
		ID string `json:"id"`
	} `json:"user"`
	Data struct {
		CustomID   string   `json:"custom_id"`
		Values     []string `json:"values"`
		Components []struct {
			Components []struct {
				CustomID string `json:"custom_id"`
				Value    string `json:"value"`
			} `json:"components"`
		} `json:"components"`
	} `json:"data"`
}

func (p *DiscordProvider) isInteractionAuthorized(in *discordInteraction) bool {
	if in.ChannelID != p.channelID {
		return false
	}
	if len(p.allowedUserIDs) == 0 && len(p.allowedRoleIDs) == 0 {
		return false
	}
	var userID string
	var roles []string
	if in.Member != nil {
		roles = in.Member.Roles
		if in.Member.User != nil {
			userID = in.Member.User.ID
		}
	}
	if userID == "" && in.User != nil {
		userID = in.User.ID
	}
	if userID != "" && slices.Contains(p.allowedUserIDs, userID) {
		return true
	}
	for _, r := range roles {
		if slices.Contains(p.allowedRoleIDs, r) {
			return true
		}
	}
	return false
}

func (p *DiscordProvider) handleInteraction(ctx context.Context, raw json.RawMessage) {
	var in discordInteraction
	if err := json.Unmarshal(raw, &in); err != nil {
		return
	}

	// Fail-closed channel + RBAC check before touching any state.
	if !p.isInteractionAuthorized(&in) {
		_ = p.respondEphemeral(ctx, in.ID, in.Token, "Unauthorized: you are not permitted to review KariNoKagi requests in this channel.")
		return
	}

	switch in.Type {
	case discordInteractionComponent:
		p.handleComponentInteraction(ctx, &in)
	case discordInteractionModalSub:
		p.handleModalSubmit(ctx, &in)
	}
}

func (p *DiscordProvider) handleComponentInteraction(ctx context.Context, in *discordInteraction) {
	customID := in.Data.CustomID
	switch {
	case strings.HasPrefix(customID, "knk:allow:"):
		uid := types.UID(strings.TrimPrefix(customID, "knk:allow:"))
		tracked, ok := p.lookupTracked(uid)
		if !ok {
			_ = p.respondEphemeral(ctx, in.ID, in.Token, "This request is no longer pending.")
			return
		}
		updated, err := p.recorder.RecordDecision(ctx, tracked.key, human.DecisionRequest{
			Action:   human.ActionAllow,
			Reviewer: "discord",
		})
		if err != nil {
			_ = p.respondEphemeral(ctx, in.ID, in.Token, "Decision failed: "+err.Error())
			return
		}
		if err := p.respondUpdateDecision(ctx, in.ID, in.Token, updated); err == nil {
			p.deleteTracked(uid)
		}

	case strings.HasPrefix(customID, "knk:deny_select:"):
		uid := types.UID(strings.TrimPrefix(customID, "knk:deny_select:"))
		tracked, ok := p.lookupTracked(uid)
		if !ok {
			_ = p.respondEphemeral(ctx, in.ID, in.Token, "This request is no longer pending.")
			return
		}
		if len(in.Data.Values) == 0 {
			_ = p.respondEphemeral(ctx, in.ID, in.Token, "No denial reason selected.")
			return
		}
		val := in.Data.Values[0]
		if val == "custom" {
			_ = p.respondCustomDenyModal(ctx, in.ID, in.Token, string(uid))
			return
		}
		if !strings.HasPrefix(val, "preset:") {
			_ = p.respondEphemeral(ctx, in.ID, in.Token, "Invalid denial selection.")
			return
		}
		maxPreset := tracked.presetCount
		if maxPreset <= 0 {
			maxPreset = len(p.presets)
		}
		idx, err := strconv.Atoi(strings.TrimPrefix(val, "preset:"))
		if err != nil || idx < 1 || idx > maxPreset {
			_ = p.respondEphemeral(ctx, in.ID, in.Token, "Invalid preset index.")
			return
		}
		updated, err := p.recorder.RecordDecision(ctx, tracked.key, human.DecisionRequest{
			Action:      human.ActionDeny,
			Reviewer:    "discord",
			PresetIndex: idx,
		})
		if err != nil {
			_ = p.respondEphemeral(ctx, in.ID, in.Token, "Decision failed: "+err.Error())
			return
		}
		if err := p.respondUpdateDecision(ctx, in.ID, in.Token, updated); err == nil {
			p.deleteTracked(uid)
		}
	}
}

func (p *DiscordProvider) handleModalSubmit(ctx context.Context, in *discordInteraction) {
	if !strings.HasPrefix(in.Data.CustomID, "knk:deny_modal:") {
		return
	}
	uid := types.UID(strings.TrimPrefix(in.Data.CustomID, "knk:deny_modal:"))
	tracked, ok := p.lookupTracked(uid)
	if !ok {
		_ = p.respondEphemeral(ctx, in.ID, in.Token, "This request is no longer pending.")
		return
	}

	var customReason string
	for _, row := range in.Data.Components {
		for _, comp := range row.Components {
			if comp.CustomID == "custom_reason" {
				customReason = strings.TrimSpace(comp.Value)
			}
		}
	}
	if customReason == "" {
		_ = p.respondEphemeral(ctx, in.ID, in.Token, "Custom denial reason must not be empty.")
		return
	}

	updated, err := p.recorder.RecordDecision(ctx, tracked.key, human.DecisionRequest{
		Action:       human.ActionDeny,
		Reviewer:     "discord",
		UseCustom:    true,
		CustomReason: customReason,
	})
	if err != nil {
		_ = p.respondEphemeral(ctx, in.ID, in.Token, "Decision failed: "+err.Error())
		return
	}
	if updated.UID == "" {
		updated.UID = uid
	}
	// Patch original alert message to strip buttons/select menu immediately.
	_ = p.UpdateOnDecision(ctx, updated)
	_ = p.respondEphemeral(ctx, in.ID, in.Token, fmt.Sprintf("Denied %s/%s: %s", updated.Namespace, updated.Name, updated.Status.DecisionReason))
}

func (p *DiscordProvider) lookupTracked(uid types.UID) (discordTrackedMsg, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneExpiredLocked(time.Now().UTC())
	t, ok := p.uidToTracked[uid]
	return t, ok
}

func (p *DiscordProvider) deleteTracked(uid types.UID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.uidToTracked, uid)
}

func (p *DiscordProvider) pruneExpiredLocked(now time.Time) {
	for uid, tracked := range p.uidToTracked {
		if !tracked.expiresAt.IsZero() && now.After(tracked.expiresAt) {
			delete(p.uidToTracked, uid)
		}
	}
}

func (p *DiscordProvider) respondEphemeral(ctx context.Context, interactionID, interactionToken, content string) error {
	payload := map[string]any{
		"type": discordCallbackChannelMsg,
		"data": map[string]any{
			"content": truncateRunes(content, defaultDecisionMaxLen),
			"flags":   discordFlagEphemeral,
		},
	}
	path := fmt.Sprintf("/interactions/%s/%s/callback", url.PathEscape(interactionID), url.PathEscape(interactionToken))
	return p.doREST(ctx, http.MethodPost, path, payload, nil)
}

func (p *DiscordProvider) respondUpdateDecision(ctx context.Context, interactionID, interactionToken string, nar *v1alpha1.NetworkAccessRequest) error {
	color := 0xDC2626
	if nar.Status.Phase == v1alpha1.PhaseApproved {
		color = 0x16A34A
	}
	payload := map[string]any{
		"type": discordCallbackUpdateMessage,
		"data": map[string]any{
			"embeds": []map[string]any{
				{
					"title":       fmt.Sprintf("KariNoKagi Review — %s", nar.Status.Phase),
					"color":       color,
					"description": fmt.Sprintf("Request `%s/%s` decided by `%s`.\n**Reason:** %s", nar.Namespace, nar.Name, nar.Status.Reviewer, truncateRunes(nar.Status.DecisionReason, 1000)),
				},
			},
			"components": []any{},
		},
	}
	path := fmt.Sprintf("/interactions/%s/%s/callback", url.PathEscape(interactionID), url.PathEscape(interactionToken))
	return p.doREST(ctx, http.MethodPost, path, payload, nil)
}

func (p *DiscordProvider) respondCustomDenyModal(ctx context.Context, interactionID, interactionToken, uid string) error {
	payload := map[string]any{
		"type": discordCallbackModal,
		"data": map[string]any{
			"custom_id": "knk:deny_modal:" + uid,
			"title":     "Deny Network Access Request",
			"components": []map[string]any{
				{
					"type": 1,
					"components": []map[string]any{
						{
							"type":        4, // Text Input
							"custom_id":   "custom_reason",
							"label":       "Custom Denial Reason",
							"style":       2, // Paragraph
							"min_length":  1,
							"max_length":  1000,
							"required":    true,
							"placeholder": "Explain why this egress request is denied...",
						},
					},
				},
			},
		},
	}
	path := fmt.Sprintf("/interactions/%s/%s/callback", url.PathEscape(interactionID), url.PathEscape(interactionToken))
	return p.doREST(ctx, http.MethodPost, path, payload, nil)
}

func (p *DiscordProvider) doREST(ctx context.Context, method, path string, payload any, out any) error {
	var bodyReader *bytes.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("discord marshal: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}

	req, err := http.NewRequestWithContext(ctx, method, p.apiBaseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("discord %s %s build failed", method, redactDiscordPath(path))
	}
	req.Header.Set("Authorization", "Bot "+p.botToken.Value())
	req.Header.Set("User-Agent", discordUserAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return scrubURLError(fmt.Sprintf("discord %s %s failed", method, redactDiscordPath(path)), err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := readBounded(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("discord %s %s returned HTTP %d", method, redactDiscordPath(path), resp.StatusCode)
	}
	if out != nil && len(bytes.TrimSpace(respBody)) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("discord decode %s %s: %w", method, redactDiscordPath(path), err)
		}
	}
	return nil
}

func redactDiscordPath(path string) string {
	if strings.HasPrefix(path, "/interactions/") {
		return "/interactions/[REDACTED]/callback"
	}
	return path
}
