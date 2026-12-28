package notifier

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/human"
)

type matrixTrackedAlert struct {
	key         client.ObjectKey
	uid         types.UID
	eventID     string
	sentAtMs    int64
	expiresAt   time.Time
	presetCount int
}

// MatrixProvider posts Continuwuity-compatible Matrix v3 room alerts and runs
// a leader-elected /_matrix/client/v3/sync consumer for authorized replies.
type MatrixProvider struct {
	homeserverURL  string
	roomID         string
	accessToken    logging.Secret
	allowedUsers   []string
	presets        []string
	recorder       DecisionRecorder
	httpClient     *http.Client
	longPollClient *http.Client
	logger         *slog.Logger
	syncTimeoutMs  int

	mu              sync.Mutex
	eventToAlert    map[string]matrixTrackedAlert    // alert event_id -> tracked alert
	uidToEvent      map[types.UID]string             // NAR UID -> alert event_id
	refToAlert      map[string]matrixTrackedAlert    // qualified "<namespace>/<name>" -> tracked alert
	processedEvents map[string]struct{}              // deduplicate reply event IDs
}

// NewMatrixProvider constructs a MatrixProvider from cfg.
func NewMatrixProvider(cfg *config.Config, recorder DecisionRecorder, opts ...Option) (*MatrixProvider, error) {
	if cfg == nil {
		return nil, errors.New("matrix provider: config must not be nil")
	}
	hs := strings.TrimRight(strings.TrimSpace(cfg.MatrixHomeserverURL), "/")
	roomID := strings.TrimSpace(cfg.MatrixRoomID)
	if hs == "" || roomID == "" || !cfg.MatrixAccessToken.IsSet() {
		return nil, errors.New("matrix provider: MATRIX_HOMESERVER_URL, MATRIX_ROOM_ID, and MATRIX_ACCESS_TOKEN are required")
	}
	if len(cfg.MatrixAllowedUsers) == 0 {
		return nil, errors.New("matrix provider: MATRIX_ALLOWED_USERS must be non-empty")
	}
	co := defaultCommonOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&co)
		}
	}
	allowed := make([]string, len(cfg.MatrixAllowedUsers))
	copy(allowed, cfg.MatrixAllowedUsers)

	return &MatrixProvider{
		homeserverURL:   hs,
		roomID:          roomID,
		accessToken:     cfg.MatrixAccessToken,
		allowedUsers:    allowed,
		presets:         cfg.DenyReasonPresets,
		recorder:        recorder,
		httpClient:      co.httpClient,
		longPollClient:  cloneClientForLongPoll(co.httpClient),
		logger:          co.logger,
		syncTimeoutMs:   co.matrixSyncTimeoutMs,
		eventToAlert:    make(map[string]matrixTrackedAlert),
		uidToEvent:      make(map[types.UID]string),
		refToAlert:      make(map[string]matrixTrackedAlert),
		processedEvents: make(map[string]struct{}),
	}, nil
}

// Name returns the provider identifier.
func (p *MatrixProvider) Name() string { return "matrix" }

// Notify posts a Matrix v3 text message listing numbered deny presets 1..N and
// reply syntax.
// Security invariant: ReviewCardURL (carrying the single-use capability token)
// is intentionally omitted so unauthorized room members and homeserver URL
// preview crawlers never receive a bearer capability token.
func (p *MatrixProvider) Notify(ctx context.Context, alert Alert) error {
	if alert.NAR == nil {
		return errors.New("matrix notify: nil NAR")
	}
	presets := effectivePresets(alert, p.presets)

	var b strings.Builder
	b.WriteString("KariNoKagi Network Access Review\n")
	b.WriteString(formatAlertSummary(alert))
	b.WriteString("\n\nDeny Reason Presets:\n")
	for i, preset := range presets {
		fmt.Fprintf(&b, "%d. %s\n", i+1, preset)
	}
	b.WriteString("\nReply to this message (or prefix with <namespace>/<name>) using:\n")
	b.WriteString("- allow [duration] (e.g. allow or allow 10m)\n")
	fmt.Fprintf(&b, "- deny <1..%d>\n", len(presets))
	b.WriteString("- deny: <custom message>")

	sentAtMs := time.Now().UnixMilli()
	eventID, err := p.sendRoomMessage(ctx, b.String(), "")
	if err != nil {
		return err
	}

	key := client.ObjectKey{Namespace: alert.NAR.Namespace, Name: alert.NAR.Name}
	tracked := matrixTrackedAlert{
		key:         key,
		uid:         alert.NAR.UID,
		eventID:     eventID,
		sentAtMs:    sentAtMs,
		expiresAt:   alert.ExpiresAt,
		presetCount: len(presets),
	}

	p.mu.Lock()
	p.pruneExpiredLocked(time.Now().UTC())
	if eventID != "" {
		p.eventToAlert[eventID] = tracked
		p.uidToEvent[alert.NAR.UID] = eventID
	}
	// Strictly require qualified "<namespace>/<name>" to prevent cross-namespace name collisions.
	p.refToAlert[alert.NAR.Namespace+"/"+alert.NAR.Name] = tracked
	p.mu.Unlock()
	return nil
}

// UpdateOnDecision posts a threaded completion reply and releases tracked maps.
func (p *MatrixProvider) UpdateOnDecision(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) error {
	if nar == nil {
		return nil
	}
	p.mu.Lock()
	eventID := p.uidToEvent[nar.UID]
	p.deleteTrackedLocked(nar.UID, eventID, nar.Namespace+"/"+nar.Name)
	p.mu.Unlock()

	if eventID == "" {
		return nil
	}
	msg := fmt.Sprintf("KariNoKagi: %s/%s marked %s by %s. Reason: %s",
		nar.Namespace, nar.Name, nar.Status.Phase, nar.Status.Reviewer, nar.Status.DecisionReason)
	_, err := p.sendRoomMessage(ctx, msg, eventID)
	return err
}

// Run executes the leader-elected /_matrix/client/v3/sync consumer loop.
func (p *MatrixProvider) Run(ctx context.Context) error {
	if p.recorder == nil {
		return errors.New("matrix consumer: DecisionRecorder must not be nil")
	}
	var since string
	backoff := 200 * time.Millisecond

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		nextBatch, err := p.syncOnce(ctx, since)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			p.logger.Warn("matrix sync error; retrying", slog.String("error", err.Error()))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
				backoff = min(backoff*2, 10*time.Second)
			}
			continue
		}
		backoff = 200 * time.Millisecond
		if nextBatch != "" {
			since = nextBatch
		}
	}
}

func (p *MatrixProvider) syncOnce(ctx context.Context, since string) (string, error) {
	pollTimeout := time.Duration(p.syncTimeoutMs)*time.Millisecond + 10*time.Second
	pollCtx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()

	q := url.Values{}
	q.Set("timeout", strconv.Itoa(p.syncTimeoutMs))
	if since != "" {
		q.Set("since", since)
	}
	endpoint := p.homeserverURL + "/_matrix/client/v3/sync?" + q.Encode()

	req, err := http.NewRequestWithContext(pollCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", errors.New("matrix sync request build failed")
	}
	req.Header.Set("Authorization", "Bearer "+p.accessToken.Value())
	req.Header.Set("User-Agent", defaultUserAgent)

	resp, err := p.longPollClient.Do(req)
	if err != nil {
		return "", scrubURLError("matrix sync failed", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readBounded(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("matrix sync returned HTTP %d", resp.StatusCode)
	}

	var syncResp struct {
		NextBatch string `json:"next_batch"`
		Rooms     struct {
			Join map[string]struct {
				Timeline struct {
					Events []matrixEvent `json:"events"`
				} `json:"timeline"`
			} `json:"join"`
		} `json:"rooms"`
	}
	if err := json.Unmarshal(body, &syncResp); err != nil {
		return "", fmt.Errorf("decode matrix sync response: %w", err)
	}

	if roomData, ok := syncResp.Rooms.Join[p.roomID]; ok {
		for _, evt := range roomData.Timeline.Events {
			p.handleRoomEvent(ctx, evt)
		}
	}
	return syncResp.NextBatch, nil
}

type matrixEvent struct {
	EventID        string `json:"event_id"`
	Type           string `json:"type"`
	Sender         string `json:"sender"`
	OriginServerTS int64  `json:"origin_server_ts"`
	Content        struct {
		MsgType   string `json:"msgtype"`
		Body      string `json:"body"`
		RelatesTo struct {
			InReplyTo struct {
				EventID string `json:"event_id"`
			} `json:"m.in_reply_to"`
		} `json:"m.relates_to"`
	} `json:"content"`
}

func (p *MatrixProvider) handleRoomEvent(ctx context.Context, evt matrixEvent) {
	if evt.Type != "m.room.message" || evt.Content.MsgType != "m.text" {
		return
	}
	// Fail-closed authorization check against MATRIX_ALLOWED_USERS.
	if !slices.Contains(p.allowedUsers, evt.Sender) {
		return
	}

	p.mu.Lock()
	p.pruneExpiredLocked(time.Now().UTC())
	if evt.EventID != "" {
		if _, seen := p.processedEvents[evt.EventID]; seen {
			p.mu.Unlock()
			return
		}
	}

	var (
		tracked matrixTrackedAlert
		found   bool
	)
	replyTo := evt.Content.RelatesTo.InReplyTo.EventID
	if replyTo != "" {
		tracked, found = p.eventToAlert[replyTo]
	}
	cleanedBody := stripMatrixReplyFallback(evt.Content.Body)
	if !found {
		// Support ONLY explicit qualified "<namespace>/<name> <command>" references.
		if first, rest, ok := strings.Cut(cleanedBody, " "); ok {
			if t, okRef := p.refToAlert[strings.TrimSpace(first)]; okRef {
				tracked = t
				found = true
				cleanedBody = strings.TrimSpace(rest)
			}
		}
	}
	if !found {
		p.mu.Unlock()
		return
	}
	// Ignore historical scrollback events that predate the alert being posted.
	if evt.OriginServerTS > 0 && tracked.sentAtMs > 0 && evt.OriginServerTS < tracked.sentAtMs {
		p.mu.Unlock()
		return
	}
	if evt.EventID != "" {
		if len(p.processedEvents) >= 4096 {
			clear(p.processedEvents)
		}
		p.processedEvents[evt.EventID] = struct{}{}
	}
	p.mu.Unlock()

	maxPreset := tracked.presetCount
	if maxPreset <= 0 {
		maxPreset = len(p.presets)
	}
	decReq, ok := ParseMatrixCommand(cleanedBody, maxPreset)
	if !ok {
		return
	}
	decReq.Reviewer = "matrix"
	if _, err := p.recorder.RecordDecision(ctx, tracked.key, decReq); err != nil {
		p.logger.Warn("matrix decision rejected",
			slog.String("namespace", tracked.key.Namespace),
			slog.String("request_name", tracked.key.Name),
			slog.String("error", err.Error()),
		)
	}
}

func (p *MatrixProvider) deleteTrackedLocked(uid types.UID, eventID, qualifiedRef string) {
	if uid != "" {
		delete(p.uidToEvent, uid)
	}
	if eventID != "" {
		delete(p.eventToAlert, eventID)
	}
	if qualifiedRef != "" {
		delete(p.refToAlert, qualifiedRef)
	}
}

func (p *MatrixProvider) pruneExpiredLocked(now time.Time) {
	for eventID, tracked := range p.eventToAlert {
		if !tracked.expiresAt.IsZero() && now.After(tracked.expiresAt) {
			p.deleteTrackedLocked(tracked.uid, eventID, tracked.key.Namespace+"/"+tracked.key.Name)
		}
	}
	for ref, tracked := range p.refToAlert {
		if !tracked.expiresAt.IsZero() && now.After(tracked.expiresAt) {
			p.deleteTrackedLocked(tracked.uid, tracked.eventID, ref)
		}
	}
}

// ParseMatrixCommand parses a Matrix operator command:
//   - "allow" or "allow <duration>"
//   - "deny <1..maxPreset>"
//   - "deny: <custom message>"
//
// Returns (req, true) on valid command, or (zero, false) fail-closed otherwise.
func ParseMatrixCommand(body string, maxPreset int) (human.DecisionRequest, bool) {
	line := strings.TrimSpace(body)
	if line == "" {
		return human.DecisionRequest{}, false
	}
	lower := strings.ToLower(line)

	// Check "deny: <custom message>" first.
	if strings.HasPrefix(lower, "deny:") {
		custom := strings.TrimSpace(line[len("deny:"):])
		if custom == "" {
			return human.DecisionRequest{}, false
		}
		return human.DecisionRequest{
			Action:       human.ActionDeny,
			UseCustom:    true,
			CustomReason: custom,
		}, true
	}

	fields := strings.Fields(line)
	if len(fields) == 0 {
		return human.DecisionRequest{}, false
	}

	switch strings.ToLower(fields[0]) {
	case "allow":
		if len(fields) == 1 {
			return human.DecisionRequest{Action: human.ActionAllow}, true
		}
		if len(fields) == 2 {
			d, err := time.ParseDuration(fields[1])
			if err != nil || d <= 0 {
				return human.DecisionRequest{}, false
			}
			return human.DecisionRequest{
				Action:      human.ActionAllow,
				OverrideTTL: d,
			}, true
		}
		return human.DecisionRequest{}, false

	case "deny":
		if len(fields) != 2 {
			return human.DecisionRequest{}, false
		}
		idx, err := strconv.Atoi(fields[1])
		if err != nil || idx < 1 || idx > maxPreset {
			return human.DecisionRequest{}, false
		}
		return human.DecisionRequest{
			Action:      human.ActionDeny,
			PresetIndex: idx,
		}, true

	default:
		return human.DecisionRequest{}, false
	}
}

func stripMatrixReplyFallback(body string) string {
	lines := strings.Split(body, "\n")
	i := 0
	for i < len(lines) && strings.HasPrefix(lines[i], ">") {
		i++
	}
	for i < len(lines) && strings.TrimSpace(lines[i]) == "" {
		i++
	}
	return strings.TrimSpace(strings.Join(lines[i:], "\n"))
}

func (p *MatrixProvider) sendRoomMessage(ctx context.Context, body, replyToEventID string) (string, error) {
	txnBytes := make([]byte, 12)
	_, _ = rand.Read(txnBytes)
	txnID := hex.EncodeToString(txnBytes)

	content := map[string]any{
		"msgtype": "m.text",
		"body":    body,
	}
	if replyToEventID != "" {
		content["m.relates_to"] = map[string]any{
			"m.in_reply_to": map[string]string{"event_id": replyToEventID},
		}
	}

	raw, err := json.Marshal(content)
	if err != nil {
		return "", err
	}

	endpoint := fmt.Sprintf("%s/_matrix/client/v3/rooms/%s/send/m.room.message/%s",
		p.homeserverURL,
		url.PathEscape(p.roomID),
		url.PathEscape(txnID),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(raw))
	if err != nil {
		return "", errors.New("matrix send message request build failed")
	}
	req.Header.Set("Authorization", "Bearer "+p.accessToken.Value())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", defaultUserAgent)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return "", scrubURLError("matrix send message failed", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := readBounded(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("matrix send message returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		EventID string `json:"event_id"`
	}
	_ = json.Unmarshal(respBody, &parsed)
	return parsed.EventID, nil
}
