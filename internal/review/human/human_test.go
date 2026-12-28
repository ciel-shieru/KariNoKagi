package human_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/human"
)

type memPromptProvider struct {
	mu      sync.Mutex
	prompts map[types.UID]string
	deleted map[types.UID]int
}

func newMemPromptProvider() *memPromptProvider {
	return &memPromptProvider{
		prompts: make(map[types.UID]string),
		deleted: make(map[types.UID]int),
	}
}

func (m *memPromptProvider) Set(uid types.UID, prompt string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prompts[uid] = prompt
}

func (m *memPromptProvider) FetchPrompt(_ context.Context, narUID types.UID) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.prompts[narUID]
	return p, ok
}

func (m *memPromptProvider) DeletePrompt(narUID types.UID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.prompts, narUID)
	m.deleted[narUID]++
}

func (m *memPromptProvider) DeleteCount(narUID types.UID) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deleted[narUID]
}

func newFakeClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme: %v", err)
	}
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.NetworkAccessRequest{}).
		WithObjects(objs...).
		Build()
}

func newPendingNAR(name, ns string, uid types.UID, createdAt time.Time, tokenHash string) *v1alpha1.NetworkAccessRequest {
	return &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         ns,
			UID:               uid,
			CreationTimestamp: metav1.NewTime(createdAt),
		},
		Spec: v1alpha1.NetworkAccessRequestSpec{
			SourcePod: v1alpha1.SourcePodRef{
				Name:           "agent-pod-1",
				UID:            types.UID("pod-uid-1"),
				PodID:          "11111111-2222-4333-8444-555555555555",
				ServiceAccount: "agent-sa",
				SessionID:      "sess-42",
			},
			PolicyKind:        v1alpha1.PolicyKindCilium,
			ValidityMode:      v1alpha1.ValidityModeTTL,
			RequestedDuration: &metav1.Duration{Duration: 20 * time.Minute},
			Justification:     "Need to query docs.example.org",
			DestinationType:   v1alpha1.DestinationTypeFQDN,
			Destination: v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"docs.example.org"}},
			},
			Ports: []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
		},
		Status: v1alpha1.NetworkAccessRequestStatus{
			Phase:             v1alpha1.PhasePendingReview,
			CallbackTokenHash: tokenHash,
		},
	}
}

func TestCallbackToken_GenerateAndVerify(t *testing.T) {
	t.Parallel()

	raw1, hash1, err := human.GenerateCallbackToken()
	if err != nil {
		t.Fatalf("GenerateCallbackToken: %v", err)
	}
	raw2, hash2, err := human.GenerateCallbackToken()
	if err != nil {
		t.Fatalf("GenerateCallbackToken 2: %v", err)
	}
	if raw1 == raw2 || hash1 == hash2 {
		t.Fatalf("tokens must be random and unique")
	}
	if len(hash1) != 64 {
		t.Fatalf("hash length = %d, want 64 hex chars", len(hash1))
	}

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	nar := newPendingNAR("nar-1", "agents", "uid-1", now.Add(-1*time.Minute), hash1)

	if err := human.VerifyCallbackToken(nar, raw1, now, 5*time.Minute); err != nil {
		t.Fatalf("expected valid token, got %v", err)
	}
	if err := human.VerifyCallbackToken(nar, raw2, now, 5*time.Minute); !errors.Is(err, human.ErrInvalidToken) {
		t.Fatalf("wrong token error = %v, want ErrInvalidToken", err)
	}
	if err := human.VerifyCallbackToken(nar, "", now, 5*time.Minute); !errors.Is(err, human.ErrInvalidToken) {
		t.Fatalf("empty token error = %v, want ErrInvalidToken", err)
	}

	// Wrong token on expired PendingReview CR MUST return ErrInvalidToken (no expiry oracle).
	if err := human.VerifyCallbackToken(nar, raw2, now.Add(4*time.Minute), 5*time.Minute); !errors.Is(err, human.ErrInvalidToken) {
		t.Fatalf("wrong token on expired CR error = %v, want ErrInvalidToken", err)
	}

	// Valid token at exact expiry boundary now == createdAt + reviewTimeout -> ErrReviewExpired.
	if err := human.VerifyCallbackToken(nar, raw1, now.Add(4*time.Minute), 5*time.Minute); !errors.Is(err, human.ErrReviewExpired) {
		t.Fatalf("expired token error = %v, want ErrReviewExpired", err)
	}

	// Already decided phase with cleared hash fails closed with ErrAlreadyDecided.
	nar.Status.Phase = v1alpha1.PhaseApproved
	nar.Status.CallbackTokenHash = ""
	if err := human.VerifyCallbackToken(nar, raw1, now, 5*time.Minute); !errors.Is(err, human.ErrAlreadyDecided) {
		t.Fatalf("decided phase error = %v, want ErrAlreadyDecided", err)
	}
}

func TestCoordinator_RecordDecision_AtomicFirstWinsAndTTLClamping(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	_, hash, err := human.GenerateCallbackToken()
	if err != nil {
		t.Fatalf("GenerateCallbackToken: %v", err)
	}

	nar := newPendingNAR("nar-race", "agents", "uid-race", now.Add(-30*time.Second), hash)
	k8sClient := newFakeClient(t, nar)
	prompts := newMemPromptProvider()
	prompts.Set("uid-race", "secret prompt")

	cfg := config.DefaultConfig()
	cfg.DefaultGrantTTL = 15 * time.Minute
	cfg.MaxGrantTTL = 30 * time.Minute
	cfg.ReviewTimeout = 5 * time.Minute

	var observed atomic.Int32
	coord, err := human.NewCoordinator(cfg, k8sClient, prompts,
		human.WithClock(func() time.Time { return now }),
		human.WithObserver(func(_ context.Context, _ *v1alpha1.NetworkAccessRequest) {
			observed.Add(1)
		}),
	)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	const racers = 8
	var wg sync.WaitGroup
	var wins atomic.Int32
	var alreadyDecided atomic.Int32

	for i := range racers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := human.DecisionRequest{
				Action:      human.ActionAllow,
				Reviewer:    "discord",
				OverrideTTL: 2 * time.Hour, // exceeds MaxGrantTTL (30m) -> must clamp
			}
			if idx%2 == 1 {
				req = human.DecisionRequest{
					Action:      human.ActionDeny,
					Reviewer:    "matrix",
					PresetIndex: 1,
				}
			}
			_, recErr := coord.RecordDecision(context.Background(), client.ObjectKey{Namespace: "agents", Name: "nar-race"}, req)
			if recErr == nil {
				wins.Add(1)
			} else if errors.Is(recErr, human.ErrAlreadyDecided) {
				alreadyDecided.Add(1)
			} else {
				t.Errorf("unexpected error from racer %d: %v", idx, recErr)
			}
		}(i)
	}
	wg.Wait()

	if wins.Load() != 1 {
		t.Fatalf("wins = %d, want exactly 1", wins.Load())
	}
	if alreadyDecided.Load() != racers-1 {
		t.Fatalf("alreadyDecided = %d, want %d", alreadyDecided.Load(), racers-1)
	}
	if observed.Load() != 1 {
		t.Fatalf("observer calls = %d, want 1", observed.Load())
	}
	if prompts.DeleteCount("uid-race") != 1 {
		t.Fatalf("prompt delete count = %d, want 1", prompts.DeleteCount("uid-race"))
	}

	var updated v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(context.Background(), client.ObjectKey{Namespace: "agents", Name: "nar-race"}, &updated); err != nil {
		t.Fatalf("Get updated NAR: %v", err)
	}
	if updated.Status.CallbackTokenHash != "" {
		t.Fatalf("CallbackTokenHash must be cleared on decision, got %q", updated.Status.CallbackTokenHash)
	}
	switch updated.Status.Phase {
	case v1alpha1.PhaseApproved:
		if updated.Status.ExpiresAt == nil || !updated.Status.ExpiresAt.Equal(&metav1.Time{Time: now.Add(30 * time.Minute)}) {
			t.Fatalf("ExpiresAt = %v, want clamped %v", updated.Status.ExpiresAt, now.Add(30*time.Minute))
		}
		if updated.Status.Reviewer != "human:discord" {
			t.Fatalf("Reviewer = %q, want human:discord", updated.Status.Reviewer)
		}
	case v1alpha1.PhaseDenied:
		if updated.Status.TerminatedAt == nil {
			t.Fatalf("TerminatedAt must be set on deny")
		}
		if updated.Status.Reviewer != "human:matrix" {
			t.Fatalf("Reviewer = %q, want human:matrix", updated.Status.Reviewer)
		}
	default:
		t.Fatalf("unexpected final phase %q", updated.Status.Phase)
	}
}

func TestCoordinator_TurnAndSessionValidityCeiling(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for _, mode := range []v1alpha1.ValidityMode{v1alpha1.ValidityModeTurn, v1alpha1.ValidityModeSession} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			_, hash, _ := human.GenerateCallbackToken()
			nar := newPendingNAR("nar-"+string(mode), "agents", types.UID("uid-"+string(mode)), now, hash)
			nar.Spec.ValidityMode = mode
			nar.Spec.RequestedDuration = &metav1.Duration{Duration: 5 * time.Minute}

			cfg := config.DefaultConfig()
			cfg.DefaultGrantTTL = 10 * time.Minute
			cfg.MaxGrantTTL = 45 * time.Minute

			coord, err := human.NewCoordinator(cfg, newFakeClient(t, nar), newMemPromptProvider(),
				human.WithClock(func() time.Time { return now }),
			)
			if err != nil {
				t.Fatalf("NewCoordinator: %v", err)
			}

			updated, err := coord.RecordDecision(context.Background(), client.ObjectKeyFromObject(nar), human.DecisionRequest{
				Action:   human.ActionAllow,
				Reviewer: "web",
			})
			if err != nil {
				t.Fatalf("RecordDecision: %v", err)
			}
			if !updated.Status.ExpiresAt.Time.Equal(now.Add(45 * time.Minute)) {
				t.Fatalf("ExpiresAt = %v, want MaxGrantTTL ceiling %v", updated.Status.ExpiresAt.Time, now.Add(45*time.Minute))
			}
		})
	}
}

func TestHTTPHandlers_ReviewCardXSSHeadersLinkScannerSafeAndDecide(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	rawToken, hash, err := human.GenerateCallbackToken()
	if err != nil {
		t.Fatalf("GenerateCallbackToken: %v", err)
	}

	nar := newPendingNAR("nar-web", "agents", "uid-web", now.Add(-10*time.Second), hash)
	nar.Spec.Justification = `Need access <script>alert("xss-just")</script>`
	nar.Status.LLMEscalationReason = `Escalated <img src=x onerror=alert(1)>`

	k8sClient := newFakeClient(t, nar)
	prompts := newMemPromptProvider()
	const xssPrompt = `User asks <script>alert("xss-prompt")</script> TOP_SECRET_PROMPT_XYZ`
	prompts.Set("uid-web", xssPrompt)

	var logBuf bytes.Buffer
	logger := logging.NewLogger(&logBuf, nil)

	cfg := config.DefaultConfig()
	cfg.PublicBaseURL = "https://karinokagi.example.com"
	cfg.DefaultGrantTTL = 15 * time.Minute
	cfg.MaxGrantTTL = time.Hour
	cfg.ReviewTimeout = 5 * time.Minute

	coord, err := human.NewCoordinator(cfg, k8sClient, prompts,
		human.WithClock(func() time.Time { return now }),
		human.WithLogger(logger),
	)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	mux := http.NewServeMux()
	coord.RegisterRoutes(mux)

	// 1. Invalid token -> 403 Forbidden.
	reqBad := httptest.NewRequest(http.MethodGet, "/review/agents/nar-web?token=wrong", nil)
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("invalid token status = %d, want 403", recBad.Code)
	}

	// 2. Valid GET renders escaped HTML card with strict headers and NEVER mutates state.
	for i := range 2 {
		req := httptest.NewRequest(http.MethodGet, "/review/agents/nar-web?token="+url.QueryEscape(rawToken), nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET #%d status = %d, want 200; body=%s", i+1, rec.Code, rec.Body.String())
		}

		// Security headers check.
		if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") || !strings.Contains(got, "frame-ancestors 'none'") || !strings.Contains(got, "form-action 'self'") {
			t.Fatalf("unexpected CSP header: %q", got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
		}

		body := rec.Body.String()
		// XSS must be HTML-escaped.
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") {
			t.Fatalf("XSS payload not escaped in HTML review card")
		}
		if !strings.Contains(body, "&lt;script&gt;alert") {
			t.Fatalf("expected escaped script text in body")
		}
		if !strings.Contains(body, "Custom message...") {
			t.Fatalf("review card missing 'Custom message...' option")
		}
		if !strings.Contains(body, "docs.example.org") || !strings.Contains(body, "443/TCP") {
			t.Fatalf("review card missing destination/ports")
		}
		if gotForms := strings.Count(body, "<form "); gotForms != 2 {
			t.Fatalf("expected 2 separate HTML forms (Approve and Deny), got %d", gotForms)
		}
	}

	// Verify GET did not mutate CR.
	var stillPending v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(context.Background(), client.ObjectKey{Namespace: "agents", Name: "nar-web"}, &stillPending); err != nil {
		t.Fatalf("Get NAR: %v", err)
	}
	if stillPending.Status.Phase != v1alpha1.PhasePendingReview {
		t.Fatalf("GET mutated phase to %q", stillPending.Status.Phase)
	}

	// 3. POST with token ONLY in query string must fail closed (403).
	reqQueryTok := httptest.NewRequest(http.MethodPost, "/api/v1/reviews/agents/nar-web/decide?token="+url.QueryEscape(rawToken), strings.NewReader(`{"action":"allow"}`))
	reqQueryTok.Header.Set("Content-Type", "application/json")
	recQueryTok := httptest.NewRecorder()
	mux.ServeHTTP(recQueryTok, reqQueryTok)
	if recQueryTok.Code != http.StatusForbidden {
		t.Fatalf("POST with query-only token status = %d, want 403", recQueryTok.Code)
	}

	// 3b. Oversized POST body (> 64 KiB) returns 413 Request Entity Too Large.
	bigBody := `{"action":"deny","reason":"` + strings.Repeat("a", 70<<10) + `"}`
	reqBig := httptest.NewRequest(http.MethodPost, "/api/v1/reviews/agents/nar-web/decide", strings.NewReader(bigBody))
	reqBig.Header.Set("Content-Type", "application/json")
	reqBig.Header.Set("Authorization", "Bearer "+rawToken)
	recBig := httptest.NewRecorder()
	mux.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", recBig.Code)
	}

	// 3c. Simultaneous numeric preset AND non-empty custom_reason fails closed (400).
	ambigForm := url.Values{
		"token":         {rawToken},
		"action":        {"deny"},
		"reviewer":      {"web"},
		"deny_preset":   {"1"},
		"custom_reason": {"Also wrote custom text"},
	}
	reqAmbig := httptest.NewRequest(http.MethodPost, "/api/v1/reviews/agents/nar-web/decide", strings.NewReader(ambigForm.Encode()))
	reqAmbig.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recAmbig := httptest.NewRecorder()
	mux.ServeHTTP(recAmbig, reqAmbig)
	if recAmbig.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous preset+custom status = %d, want 400", recAmbig.Code)
	}

	// 4. Form POST with custom deny selected and EMPTY text fails closed (400).
	emptyForm := url.Values{
		"token":         {rawToken},
		"action":        {"deny"},
		"reviewer":      {"web"},
		"deny_preset":   {"custom"},
		"custom_reason": {"   "},
	}
	reqEmptyCustom := httptest.NewRequest(http.MethodPost, "/api/v1/reviews/agents/nar-web/decide", strings.NewReader(emptyForm.Encode()))
	reqEmptyCustom.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recEmptyCustom := httptest.NewRecorder()
	mux.ServeHTTP(recEmptyCustom, reqEmptyCustom)
	if recEmptyCustom.Code != http.StatusBadRequest {
		t.Fatalf("empty custom deny status = %d, want 400", recEmptyCustom.Code)
	}

	// 5. Valid form POST with custom deny reason succeeds (200) and consumes token + prompt.
	validForm := url.Values{
		"token":         {rawToken},
		"action":        {"deny"},
		"reviewer":      {"web"},
		"deny_preset":   {"custom"},
		"custom_reason": {"Use the internal documentation mirror instead."},
	}
	reqDeny := httptest.NewRequest(http.MethodPost, "/api/v1/reviews/agents/nar-web/decide", strings.NewReader(validForm.Encode()))
	reqDeny.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recDeny := httptest.NewRecorder()
	mux.ServeHTTP(recDeny, reqDeny)
	if recDeny.Code != http.StatusOK {
		t.Fatalf("valid custom deny status = %d, want 200; body=%s", recDeny.Code, recDeny.Body.String())
	}

	var decided v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(context.Background(), client.ObjectKey{Namespace: "agents", Name: "nar-web"}, &decided); err != nil {
		t.Fatalf("Get decided NAR: %v", err)
	}
	if decided.Status.Phase != v1alpha1.PhaseDenied {
		t.Fatalf("Phase = %q, want Denied", decided.Status.Phase)
	}
	if decided.Status.DecisionReason != "Use the internal documentation mirror instead." {
		t.Fatalf("DecisionReason = %q", decided.Status.DecisionReason)
	}
	if decided.Status.CallbackTokenHash != "" {
		t.Fatalf("CallbackTokenHash was not cleared")
	}
	if prompts.DeleteCount("uid-web") != 1 {
		t.Fatalf("prompt was not deleted on decision")
	}

	// 6. Replaying the single-use token returns 409 Conflict (without disclosing DecisionReason on GET).
	reqReplay := httptest.NewRequest(http.MethodPost, "/api/v1/reviews/agents/nar-web/decide", strings.NewReader(validForm.Encode()))
	reqReplay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recReplay := httptest.NewRecorder()
	mux.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusConflict {
		t.Fatalf("replay status = %d, want 409", recReplay.Code)
	}
	reqGetDecided := httptest.NewRequest(http.MethodGet, "/review/agents/nar-web?token="+url.QueryEscape(rawToken), nil)
	recGetDecided := httptest.NewRecorder()
	mux.ServeHTTP(recGetDecided, reqGetDecided)
	if recGetDecided.Code != http.StatusConflict {
		t.Fatalf("GET decided status = %d, want 409", recGetDecided.Code)
	}
	if strings.Contains(recGetDecided.Body.String(), "Use the internal documentation mirror") {
		t.Fatalf("SECURITY VIOLATION: 409 review page leaked DecisionReason")
	}

	// 7. Logs must NEVER contain user_prompt or raw callback token.
	logs := logBuf.String()
	if strings.Contains(logs, "TOP_SECRET_PROMPT_XYZ") {
		t.Fatalf("SECURITY VIOLATION: user_prompt leaked into logs: %s", logs)
	}
	if strings.Contains(logs, rawToken) {
		t.Fatalf("SECURITY VIOLATION: raw callback token leaked into logs: %s", logs)
	}
}

func TestHTTPHandlers_JSONDecideWithBearerToken(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	rawToken, hash, _ := human.GenerateCallbackToken()
	nar := newPendingNAR("nar-ntfy", "agents", "uid-ntfy", now, hash)

	k8sClient := newFakeClient(t, nar)
	cfg := config.DefaultConfig()
	cfg.DefaultGrantTTL = 15 * time.Minute
	cfg.MaxGrantTTL = time.Hour

	coord, err := human.NewCoordinator(cfg, k8sClient, newMemPromptProvider(),
		human.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	mux := http.NewServeMux()
	coord.RegisterRoutes(mux)

	payload := `{"action":"allow","reviewer":"ntfy","ttl":"10m"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/reviews/agents/nar-ntfy/decide", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+rawToken)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("JSON decide status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode JSON response: %v", err)
	}
	if resp["phase"] != string(v1alpha1.PhaseApproved) {
		t.Fatalf("resp phase = %v, want Approved", resp["phase"])
	}
	if resp["reviewer"] != "human:ntfy" {
		t.Fatalf("resp reviewer = %v, want human:ntfy", resp["reviewer"])
	}
}

type alwaysConflictStatusClient struct {
	client.Client
}

type alwaysConflictStatusWriter struct {
	client.SubResourceWriter
}

func (w alwaysConflictStatusWriter) Update(_ context.Context, _ client.Object, _ ...client.SubResourceUpdateOption) error {
	return apierrors.NewConflict(v1alpha1.GroupVersion.WithResource("networkaccessrequests").GroupResource(), "nar-conflict", errors.New("concurrent update"))
}

func (c alwaysConflictStatusClient) Status() client.SubResourceWriter {
	return alwaysConflictStatusWriter{SubResourceWriter: c.Client.Status()}
}

func TestCoordinator_PendingReviewConflictNotMisclassifiedAsAlreadyDecided(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	_, hash, _ := human.GenerateCallbackToken()
	nar := newPendingNAR("nar-conflict", "agents", "uid-conflict", now, hash)

	baseClient := newFakeClient(t, nar)
	conflictClient := alwaysConflictStatusClient{Client: baseClient}

	cfg := config.DefaultConfig()
	coord, err := human.NewCoordinator(cfg, conflictClient, newMemPromptProvider(),
		human.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	_, err = coord.RecordDecision(context.Background(), client.ObjectKeyFromObject(nar), human.DecisionRequest{
		Action:   human.ActionAllow,
		Reviewer: "web",
	})
	if err == nil {
		t.Fatalf("expected conflict error")
	}
	if errors.Is(err, human.ErrAlreadyDecided) {
		t.Fatalf("PendingReview conflict must NOT be misclassified as ErrAlreadyDecided: %v", err)
	}
	if !apierrors.IsConflict(err) {
		t.Fatalf("expected wrapped K8s conflict error, got %v", err)
	}
}
