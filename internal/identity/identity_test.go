package identity_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/peer"
)

const (
	validPodID  = "12345678-1234-4123-8123-123456789abc"
	validPodID2 = "abcdef01-2345-4678-9abc-def012345678"
)

type stubTokenReviewer struct {
	fn func(ctx context.Context, tr *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error)
}

func (s stubTokenReviewer) Create(ctx context.Context, tr *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	return s.fn(ctx, tr)
}

func newIdentityTestConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.PodNamespace = "karinokagi"
	cfg.PodName = "karinokagi-0"
	cfg.ServiceAccountName = "karinokagi"
	cfg.AllowedAudiences = []string{config.DefaultDomainPrefix}
	cfg.AuthorizedSubjects = []config.AuthorizedSubject{
		{Namespace: "agents", ServiceAccount: "agent-sa"},
	}
	cfg.AttestationTTL = 15 * time.Second
	return cfg
}

func newFakePodClient(t *testing.T, objs ...runtime.Object) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 scheme: %v", err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objs...).Build()
}

func enrolledRunningPod(ns, name string, uid types.UID, podID string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       uid,
			Labels: map[string]string{
				config.LabelKey(config.DefaultDomainPrefix, config.LabelEnrolledSuffix): "true",
				config.LabelKey(config.DefaultDomainPrefix, config.LabelPodIDSuffix):    podID,
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func validTokenReviewFor(ns, sa, podName string, podUID types.UID) *authenticationv1.TokenReview {
	return &authenticationv1.TokenReview{
		Status: authenticationv1.TokenReviewStatus{
			Authenticated: true,
			Audiences:     []string{config.DefaultDomainPrefix},
			User: authenticationv1.UserInfo{
				Username: "system:serviceaccount:" + ns + ":" + sa,
				Extra: map[string]authenticationv1.ExtraValue{
					"authentication.kubernetes.io/pod-name": {podName},
					"authentication.kubernetes.io/pod-uid":  {string(podUID)},
				},
			},
		},
	}
}

func TestPromptRedactionAcrossAllFormatters(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := logging.NewLogger(&buf, slog.LevelDebug)
	caller := &identity.VerifiedCaller{
		Namespace:      "agents",
		PodName:        "pod-a",
		PodUID:         types.UID("uid-a"),
		PodID:          validPodID,
		ServiceAccount: "agent-sa",
		SessionID:      "sess-1",
		UserPrompt:     "TOP_SECRET_USER_PROMPT_DO_NOT_LOG",
	}
	req := identity.AttestRequest{
		ToolName:   attest.ToolRequestNetworkAccess,
		SessionID:  "sess-1",
		UserPrompt: "ATTEST_REQ_SECRET_PROMPT_888",
	}

	logger.Info("resolved caller", "caller", caller, "val", *caller, "nil_caller", (*identity.VerifiedCaller)(nil), "req", req)
	out := buf.String()

	for label, formatted := range map[string]string{
		"slog":             out,
		"caller_v":         fmt.Sprintf("%v", caller),
		"caller_go":        fmt.Sprintf("%#v", caller),
		"caller_val_go":    fmt.Sprintf("%#v", *caller),
		"caller_nil_go":    fmt.Sprintf("%#v", (*identity.VerifiedCaller)(nil)),
		"attest_req_v":     fmt.Sprintf("%v", req),
		"attest_req_go":    fmt.Sprintf("%#v", req),
		"attest_req_ptrgo": fmt.Sprintf("%#v", &req),
	} {
		for _, secret := range []string{"TOP_SECRET_USER_PROMPT_DO_NOT_LOG", "ATTEST_REQ_SECRET_PROMPT_888"} {
			if strings.Contains(formatted, secret) {
				t.Fatalf("secret %q leaked via %s: %s", secret, label, formatted)
			}
		}
	}
	if !strings.Contains(out, logging.RedactedValue) {
		t.Fatalf("expected %s in slog output: %s", logging.RedactedValue, out)
	}
}

func TestResolveDirectTokenLayer2AndLayer3(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cfg := newIdentityTestConfig()
	livePod := enrolledRunningPod("agents", "agent-1", "uid-live-1", validPodID)

	t.Run("valid enrolled running pod succeeds", func(t *testing.T) {
		tr := stubTokenReviewer{fn: func(_ context.Context, req *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
			if len(req.Spec.Audiences) != 1 || req.Spec.Audiences[0] != config.DefaultDomainPrefix {
				t.Errorf("unexpected audiences: %v", req.Spec.Audiences)
			}
			return validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1"), nil
		}}
		reader := newFakePodClient(t, livePod)
		attestor, err := identity.NewOutOfBandHookAttestor(cfg, tr, reader, reader, attest.NewMemoryStore(cfg.AttestationTTL))
		if err != nil {
			t.Fatalf("NewOutOfBandHookAttestor: %v", err)
		}

		// Ensure Resolver interface compliance.
		var resolver identity.Resolver = attestor
		caller, err := resolver.ResolveDirectToken(ctx, "valid-sa-jwt")
		if err != nil {
			t.Fatalf("ResolveDirectToken: %v", err)
		}
		if caller.Namespace != "agents" || caller.PodName != "agent-1" || caller.PodUID != "uid-live-1" || caller.PodID != validPodID || caller.ServiceAccount != "agent-sa" {
			t.Fatalf("unexpected caller: %+v", caller)
		}
	})

	t.Run("stale cache falls back to direct APIReader on NotFound and UID mismatch", func(t *testing.T) {
		tr := stubTokenReviewer{fn: func(_ context.Context, _ *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
			return validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-new"), nil
		}}

		// Case 1: NotFound in cache, present in APIReader.
		emptyCache := newFakePodClient(t)
		freshAPI := newFakePodClient(t, enrolledRunningPod("agents", "agent-1", "uid-new", validPodID))
		a1, err := identity.NewOutOfBandHookAttestor(cfg, tr, emptyCache, freshAPI, attest.NewMemoryStore(cfg.AttestationTTL))
		if err != nil {
			t.Fatalf("NewOutOfBandHookAttestor: %v", err)
		}
		caller1, err := a1.ResolveDirectToken(ctx, "tok")
		if err != nil || caller1.PodUID != "uid-new" {
			t.Fatalf("fallback on NotFound failed: caller=%+v err=%v", caller1, err)
		}

		// Case 2: Stale UID in cache, fresh UID in APIReader.
		staleCache := newFakePodClient(t, enrolledRunningPod("agents", "agent-1", "uid-old", validPodID2))
		a2, err := identity.NewOutOfBandHookAttestor(cfg, tr, staleCache, freshAPI, attest.NewMemoryStore(cfg.AttestationTTL))
		if err != nil {
			t.Fatalf("NewOutOfBandHookAttestor: %v", err)
		}
		caller2, err := a2.ResolveDirectToken(ctx, "tok")
		if err != nil || caller2.PodUID != "uid-new" || caller2.PodID != validPodID {
			t.Fatalf("fallback on UID mismatch failed: caller=%+v err=%v", caller2, err)
		}
	})

	t.Run("fail-closed rejections", func(t *testing.T) {
		now := metav1.Now()
		terminatingPod := enrolledRunningPod("agents", "agent-1", "uid-live-1", validPodID)
		terminatingPod.DeletionTimestamp = &now
		terminatingPod.Finalizers = []string{"example.com/hold"}

		pendingPod := enrolledRunningPod("agents", "agent-1", "uid-live-1", validPodID)
		pendingPod.Status.Phase = corev1.PodPending

		unenrolledPod := enrolledRunningPod("agents", "agent-1", "uid-live-1", validPodID)
		delete(unenrolledPod.Labels, config.LabelKey(config.DefaultDomainPrefix, config.LabelEnrolledSuffix))

		badUUIDPod := enrolledRunningPod("agents", "agent-1", "uid-live-1", "12345678-1234-1123-8123-123456789abc") // v1, not v4
		upperUUIDPod := enrolledRunningPod("agents", "agent-1", "uid-live-1", strings.ToUpper(validPodID))
		wrongUIDPod := enrolledRunningPod("agents", "agent-1", "uid-other", validPodID)

		cases := []struct {
			name   string
			token  string
			trResp *authenticationv1.TokenReview
			trErr  error
			pod    *corev1.Pod
		}{
			{"empty token", "", validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1"), nil, livePod},
			{"oversized token", strings.Repeat("a", peer.MaxBearerTokenBytes+1), validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1"), nil, livePod},
			{"tokenreview api error", "tok", nil, errors.New("apiserver down"), livePod},
			{"unauthenticated", "tok", &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}, nil, livePod},
			{"wrong audience", "tok", &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
				Authenticated: true,
				Audiences:     []string{"https://kubernetes.default.svc"},
				User:          validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1").Status.User,
			}}, nil, livePod},
			{"non-serviceaccount user", "tok", &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
				Authenticated: true,
				Audiences:     []string{config.DefaultDomainPrefix},
				User:          authenticationv1.UserInfo{Username: "system:anonymous"},
			}}, nil, livePod},
			{"unauthorized subject", "tok", validTokenReviewFor("other-ns", "agent-sa", "agent-1", "uid-live-1"), nil, enrolledRunningPod("other-ns", "agent-1", "uid-live-1", validPodID)},
			{"missing pod-name extra", "tok", &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
				Authenticated: true,
				Audiences:     []string{config.DefaultDomainPrefix},
				User: authenticationv1.UserInfo{
					Username: "system:serviceaccount:agents:agent-sa",
					Extra:    map[string]authenticationv1.ExtraValue{"authentication.kubernetes.io/pod-uid": {"uid-live-1"}},
				},
			}}, nil, livePod},
			{"ambiguous multi pod-uid extra", "tok", &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
				Authenticated: true,
				Audiences:     []string{config.DefaultDomainPrefix},
				User: authenticationv1.UserInfo{
					Username: "system:serviceaccount:agents:agent-sa",
					Extra: map[string]authenticationv1.ExtraValue{
						"authentication.kubernetes.io/pod-name": {"agent-1"},
						"authentication.kubernetes.io/pod-uid":  {"uid-live-1", "uid-live-2"},
					},
				},
			}}, nil, livePod},
			{"uid mismatch", "tok", validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1"), nil, wrongUIDPod},
			{"terminating pod", "tok", validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1"), nil, terminatingPod},
			{"pending pod", "tok", validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1"), nil, pendingPod},
			{"unenrolled pod", "tok", validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1"), nil, unenrolledPod},
			{"non-v4 pod-id", "tok", validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1"), nil, badUUIDPod},
			{"uppercase pod-id", "tok", validTokenReviewFor("agents", "agent-sa", "agent-1", "uid-live-1"), nil, upperUUIDPod},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tr := stubTokenReviewer{fn: func(_ context.Context, _ *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
					return tc.trResp, tc.trErr
				}}
				reader := newFakePodClient(t, tc.pod)
				a, err := identity.NewOutOfBandHookAttestor(cfg, tr, reader, reader, attest.NewMemoryStore(cfg.AttestationTTL))
				if err != nil {
					t.Fatalf("NewOutOfBandHookAttestor: %v", err)
				}
				if got, err := a.ResolveDirectToken(ctx, tc.token); err == nil {
					t.Fatalf("expected error for %s, got caller %+v", tc.name, got)
				}
			})
		}
	})
}

func TestHandleAttestAndResolveMCPCall(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cfg := newIdentityTestConfig()
	podA := enrolledRunningPod("agents", "pod-a", "uid-a", validPodID)
	podB := enrolledRunningPod("agents", "pod-b", "uid-b", validPodID2)
	reader := newFakePodClient(t, podA, podB)

	tr := stubTokenReviewer{fn: func(_ context.Context, req *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
		switch req.Spec.Token {
		case "tok-pod-a":
			return validTokenReviewFor("agents", "agent-sa", "pod-a", "uid-a"), nil
		case "tok-pod-b":
			return validTokenReviewFor("agents", "agent-sa", "pod-b", "uid-b"), nil
		case "tok-unauth-subj":
			return validTokenReviewFor("rogue-ns", "rogue-sa", "pod-x", "uid-x"), nil
		default:
			return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}, nil
		}
	}}

	var logBuf bytes.Buffer
	logger := logging.NewLogger(&logBuf, slog.LevelDebug)
	store := attest.NewMemoryStore(cfg.AttestationTTL)
	attestor, err := identity.NewOutOfBandHookAttestor(cfg, tr, reader, reader, store, identity.WithLogger(logger))
	if err != nil {
		t.Fatalf("NewOutOfBandHookAttestor: %v", err)
	}

	postAttest := func(token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/attest", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		attestor.HandleAttest(rec, req)
		return rec
	}

	t.Run("validation and security rejections on /api/v1/attest", func(t *testing.T) {
		// Wrong HTTP method -> 405.
		getReq := httptest.NewRequest(http.MethodGet, "/api/v1/attest", nil)
		getRec := httptest.NewRecorder()
		attestor.HandleAttest(getRec, getReq)
		if getRec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET status = %d, want 405", getRec.Code)
		}

		// Missing or non-JSON Content-Type -> 415.
		badCTReq := httptest.NewRequest(http.MethodPost, "/api/v1/attest", strings.NewReader(`{}`))
		badCTReq.Header.Set("Authorization", "Bearer tok-pod-a")
		badCTReq.Header.Set("Content-Type", "text/plain")
		badCTRec := httptest.NewRecorder()
		attestor.HandleAttest(badCTRec, badCTReq)
		if badCTRec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("wrong Content-Type status = %d, want 415", badCTRec.Code)
		}

		// Missing token -> 401.
		if rec := postAttest("", `{}`); rec.Code != http.StatusUnauthorized {
			t.Fatalf("missing token status = %d, want 401", rec.Code)
		}

		// Oversized token -> 401.
		if rec := postAttest(strings.Repeat("x", peer.MaxBearerTokenBytes+1), `{}`); rec.Code != http.StatusUnauthorized {
			t.Fatalf("oversized token status = %d, want 401", rec.Code)
		}

		// Unauthorized subject -> 403.
		if rec := postAttest("tok-unauth-subj", `{"tool_name":"list_active_network_access","tool_input":{},"session_id":"s1"}`); rec.Code != http.StatusForbidden {
			t.Fatalf("unauthorized subject status = %d, want 403", rec.Code)
		}

		// Unknown JSON field -> 400.
		if rec := postAttest("tok-pod-a", `{"tool_name":"list_active_network_access","tool_input":{},"session_id":"s1","extra":true}`); rec.Code != http.StatusBadRequest {
			t.Fatalf("unknown field status = %d, want 400", rec.Code)
		}

		// Pre-set _attestation_id in tool_input -> 400.
		if rec := postAttest("tok-pod-a", `{"tool_name":"list_active_network_access","tool_input":{"_attestation_id":"forged"},"session_id":"s1"}`); rec.Code != http.StatusBadRequest {
			t.Fatalf("pre-set _attestation_id status = %d, want 400", rec.Code)
		}

		// Empty session_id -> 400.
		if rec := postAttest("tok-pod-a", `{"tool_name":"list_active_network_access","tool_input":{},"session_id":"   "}`); rec.Code != http.StatusBadRequest {
			t.Fatalf("empty session_id status = %d, want 400", rec.Code)
		}

		// user_prompt FORBIDDEN on tools other than request_network_access!
		for _, tool := range []string{
			attest.ToolListActiveNetworkAccess,
			attest.ToolListDeniedNetworkAccess,
			attest.ToolListExpiredNetworkAccess,
			attest.ToolRevokeNetworkAccess,
		} {
			body := `{"tool_name":"` + tool + `","tool_input":{},"session_id":"s1","user_prompt":"should not be allowed"}`
			if rec := postAttest("tok-pod-a", body); rec.Code != http.StatusBadRequest {
				t.Fatalf("user_prompt on %s status = %d, want 400", tool, rec.Code)
			}
		}

		// Oversized body -> 413.
		huge := `{"tool_name":"request_network_access","tool_input":{},"session_id":"s1","user_prompt":"` + strings.Repeat("a", 300*1024) + `"}`
		if rec := postAttest("tok-pod-a", huge); rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized body status = %d, want 413", rec.Code)
		}
	})

	t.Run("exact _attestation_id flow and anti-spoofing headers", func(t *testing.T) {
		body := `{
			"tool_name": "mcp__karinokagi__request_network_access",
			"tool_input": {"destination": {"fqdn": {"hostnames": ["arxiv.org"]}}, "ports": [{"port": 443, "protocol": "TCP"}], "justification": "papers"},
			"session_id": "sess-123",
			"user_prompt": "SECRET_ARXIV_PROMPT_777"
		}`
		rec := postAttest("tok-pod-a", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("attest status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			AttestationID string    `json:"attestation_id"`
			ExpiresAt     time.Time `json:"expires_at"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode attest resp: %v", err)
		}
		if len(resp.AttestationID) != 32 {
			t.Fatalf("expected 32-char hex attestation_id, got %q", resp.AttestationID)
		}

		// MCP call carries spoofed client headers; KariNoKagi MUST ignore them and use attested Pod A identity!
		mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		mcpReq.Header.Set("X-Forwarded-For", "10.99.99.99")
		mcpReq.Header.Set("X-Pod-Name", "pod-b")
		mcpArgs := json.RawMessage(`{"_attestation_id":"` + resp.AttestationID + `","ports":[{"protocol":"TCP","port":443.0}],"justification":"papers","destination":{"fqdn":{"hostnames":["arxiv.org"]}}}`)

		caller, err := attestor.ResolveMCPCall(ctx, mcpReq, "request_network_access", mcpArgs)
		if err != nil {
			t.Fatalf("ResolveMCPCall: %v", err)
		}
		if caller.PodUID != "uid-a" || caller.PodID != validPodID || caller.SessionID != "sess-123" || caller.UserPrompt != "SECRET_ARXIV_PROMPT_777" {
			t.Fatalf("unexpected resolved caller: %+v", caller)
		}

		// Replay must fail closed (single-use).
		if _, err := attestor.ResolveMCPCall(ctx, mcpReq, "request_network_access", mcpArgs); err == nil {
			t.Fatal("expected single-use replay to fail closed")
		}

		// Assert neither prompt nor token leaked to logs.
		logs := logBuf.String()
		for _, forbidden := range []string{"SECRET_ARXIV_PROMPT_777", "tok-pod-a"} {
			if strings.Contains(logs, forbidden) {
				t.Fatalf("sensitive string %q leaked into logs: %s", forbidden, logs)
			}
		}
	})

	t.Run("hash-only DeepSeek flow and cross-pod collision fail-close", func(t *testing.T) {
		sameBody := `{"tool_name":"karinokagi_list_active_network_access","tool_input":{},"session_id":"sess-ds"}`
		if rec := postAttest("tok-pod-a", sameBody); rec.Code != http.StatusOK {
			t.Fatalf("attest A status = %d", rec.Code)
		}

		// Single pod hash match succeeds (even with nil/omitted MCP arguments for zero-arg list tool).
		caller, err := attestor.ResolveMCPCall(ctx, httptest.NewRequest(http.MethodPost, "/mcp", nil), "list_active_network_access", nil)
		if err != nil {
			t.Fatalf("ResolveMCPCall hash-only: %v", err)
		}
		if caller.PodUID != "uid-a" || caller.SessionID != "sess-ds" || caller.UserPrompt != "" {
			t.Fatalf("unexpected caller: %+v", caller)
		}

		// Both Pod A and Pod B attest identical hash simultaneously -> fail closed!
		if rec := postAttest("tok-pod-a", sameBody); rec.Code != http.StatusOK {
			t.Fatalf("attest A2 status = %d", rec.Code)
		}
		if rec := postAttest("tok-pod-b", sameBody); rec.Code != http.StatusOK {
			t.Fatalf("attest B2 status = %d", rec.Code)
		}
		if _, err := attestor.ResolveMCPCall(ctx, httptest.NewRequest(http.MethodPost, "/mcp", nil), "list_active_network_access", json.RawMessage(`{}`)); !errors.Is(err, attest.ErrHashCollision) {
			t.Fatalf("cross-pod collision err = %v, want ErrHashCollision", err)
		}
	})
}

func TestMultiReplicaActiveActiveAttestationSecurity(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	certDir := writeTestCertBundle(t)
	peerTokenPath := filepath.Join(t.TempDir(), "peer-token")
	if err := os.WriteFile(peerTokenPath, []byte("controller-peer-jwt"), 0o400); err != nil {
		t.Fatalf("write peer token: %v", err)
	}

	cfg := newIdentityTestConfig()
	cfg.PeerCertDir = certDir
	cfg.PeerTokenPath = peerTokenPath
	cfg.PeerHeadlessService = "karinokagi-peer"

	podA := enrolledRunningPod("agents", "agent-pod-a", "uid-agent-a", validPodID)
	podB := enrolledRunningPod("agents", "agent-pod-b", "uid-agent-b", validPodID2)
	podReader := newFakePodClient(t, podA, podB)
	logger := logging.NewLogger(&bytes.Buffer{}, slog.LevelError)

	tr := stubTokenReviewer{fn: func(_ context.Context, req *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
		switch req.Spec.Token {
		case "agent-a-jwt":
			return validTokenReviewFor("agents", "agent-sa", "agent-pod-a", "uid-agent-a"), nil
		case "agent-b-jwt":
			return validTokenReviewFor("agents", "agent-sa", "agent-pod-b", "uid-agent-b"), nil
		case "controller-peer-jwt":
			return &authenticationv1.TokenReview{
				Status: authenticationv1.TokenReviewStatus{
					Authenticated: true,
					Audiences:     []string{config.DefaultDomainPrefix},
					User:          authenticationv1.UserInfo{Username: "system:serviceaccount:karinokagi:karinokagi"},
				},
			}, nil
		default:
			return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}, nil
		}
	}}

	reloader, err := peer.NewCertReloader(certDir, logger)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	startReplicaPeer := func(store attest.Store) *httptest.Server {
		peerAuth, err := peer.NewTokenAuthenticator(cfg, tr)
		if err != nil {
			t.Fatalf("peerAuth: %v", err)
		}
		peerSrv, err := peer.NewServer(cfg, store, attest.NewPromptStore(), peerAuth, reloader, logger)
		if err != nil {
			t.Fatalf("peerSrv: %v", err)
		}
		ts := httptest.NewUnstartedServer(peerSrv.Handler())
		ts.TLS, err = reloader.ServerTLSConfig()
		if err != nil {
			t.Fatalf("ServerTLSConfig: %v", err)
		}
		ts.StartTLS()
		t.Cleanup(ts.Close)
		return ts
	}

	doAttest := func(attestor *identity.OutOfBandHookAttestor, jwt, body string) string {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/attest", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+jwt)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		attestor.HandleAttest(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("attest failed: %d %s", rec.Code, rec.Body.String())
		}
		var out identity.AttestResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal attest response: %v", err)
		}
		return out.AttestationID
	}

	reqBody := `{
		"tool_name": "request_network_access",
		"tool_input": {"destination":{"fqdn":{"hostnames":["docs.cilium.io"]}},"ports":[{"port":443,"protocol":"TCP"}],"justification":"read docs"},
		"session_id": "sess-ha",
		"user_prompt": "Check Cilium DNS policy docs"
	}`
	mcpArgs := json.RawMessage(`{"ports":[{"protocol":"TCP","port":443}],"justification":"read docs","destination":{"fqdn":{"hostnames":["docs.cilium.io"]}}}`)

	t.Run("attest on Replica A, resolve on Replica B over DNS-SAN-only TLS", func(t *testing.T) {
		storeA := attest.NewMemoryStore(cfg.AttestationTTL)
		storeB := attest.NewMemoryStore(cfg.AttestationTTL)
		tsA := startReplicaPeer(storeA)

		attestorA, _ := identity.NewOutOfBandHookAttestor(cfg, tr, podReader, podReader, storeA, identity.WithLogger(logger))
		peerClientB, err := peer.NewClient(cfg, staticPeerList{tsA.Listener.Addr().String()}, reloader, peer.WithLogger(logger))
		if err != nil {
			t.Fatalf("peerClientB: %v", err)
		}
		attestorB, _ := identity.NewOutOfBandHookAttestor(cfg, tr, podReader, podReader, storeB,
			identity.WithPeerClient(peerClientB),
			identity.WithLogger(logger),
		)

		doAttest(attestorA, "agent-a-jwt", reqBody)
		caller, err := attestorB.ResolveMCPCall(ctx, httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", mcpArgs)
		if err != nil {
			t.Fatalf("ResolveMCPCall on Replica B failed: %v", err)
		}
		if caller.PodUID != "uid-agent-a" || caller.PodID != validPodID || caller.UserPrompt != "Check Cilium DNS policy docs" {
			t.Fatalf("unexpected caller: %+v", caller)
		}
	})

	t.Run("local(Pod A) + peer(Pod B) collision fails closed without deleting Pod A's _attestation_id", func(t *testing.T) {
		store1 := attest.NewMemoryStore(cfg.AttestationTTL)
		store2 := attest.NewMemoryStore(cfg.AttestationTTL)
		ts2 := startReplicaPeer(store2)

		peerClient1, err := peer.NewClient(cfg, staticPeerList{ts2.Listener.Addr().String()}, reloader, peer.WithLogger(logger))
		if err != nil {
			t.Fatalf("peerClient1: %v", err)
		}
		attestor1, _ := identity.NewOutOfBandHookAttestor(cfg, tr, podReader, podReader, store1,
			identity.WithPeerClient(peerClient1),
			identity.WithLogger(logger),
		)
		attestor2, _ := identity.NewOutOfBandHookAttestor(cfg, tr, podReader, podReader, store2, identity.WithLogger(logger))

		// Pod A attests on Replica 1; Pod B attests identical input on Replica 2.
		idA := doAttest(attestor1, "agent-a-jwt", reqBody)
		_ = doAttest(attestor2, "agent-b-jwt", reqBody)

		// Hash-only MCP call lands on Replica 1 -> MUST NOT silently hijack Pod A; MUST fail closed!
		if got, err := attestor1.ResolveMCPCall(ctx, httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", mcpArgs); !errors.Is(err, attest.ErrHashCollision) {
			t.Fatalf("local+peer collision err = %v (got=%+v), want ErrHashCollision", err, got)
		}

		// Pod A's record was NOT deleted during collision check and remains consumable via exact _attestation_id!
		exactArgs := json.RawMessage(`{"_attestation_id":"` + idA + `","ports":[{"protocol":"TCP","port":443}],"justification":"read docs","destination":{"fqdn":{"hostnames":["docs.cilium.io"]}}}`)
		callerA, err := attestor1.ResolveMCPCall(ctx, httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", exactArgs)
		if err != nil || callerA.PodUID != "uid-agent-a" {
			t.Fatalf("exact _attestation_id call for Pod A after collision failed: caller=%+v err=%v", callerA, err)
		}
	})

	t.Run("peer1(match) + peer2(500) fails closed on hash-only ResolveMCPCall", func(t *testing.T) {
		storeLocal := attest.NewMemoryStore(cfg.AttestationTTL)
		storePeer1 := attest.NewMemoryStore(cfg.AttestationTTL)
		tsPeer1 := startReplicaPeer(storePeer1)
		attestorPeer1, _ := identity.NewOutOfBandHookAttestor(cfg, tr, podReader, podReader, storePeer1, identity.WithLogger(logger))
		doAttest(attestorPeer1, "agent-a-jwt", reqBody)

		tsPeer2Err := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "internal error", http.StatusInternalServerError)
		}))
		tsPeer2Err.TLS, _ = reloader.ServerTLSConfig()
		tsPeer2Err.StartTLS()
		defer tsPeer2Err.Close()

		peerCli, err := peer.NewClient(cfg, staticPeerList{tsPeer1.Listener.Addr().String(), tsPeer2Err.Listener.Addr().String()}, reloader, peer.WithLogger(logger))
		if err != nil {
			t.Fatalf("peerCli: %v", err)
		}
		attestorLocal, _ := identity.NewOutOfBandHookAttestor(cfg, tr, podReader, podReader, storeLocal,
			identity.WithPeerClient(peerCli),
			identity.WithLogger(logger),
		)

		if got, err := attestorLocal.ResolveMCPCall(ctx, httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", mcpArgs); err == nil {
			t.Fatalf("expected fail-closed error when peer2 returns 500, got %+v", got)
		}
	})

	t.Run("same-pod 2 attestations split across 2 replicas consumes only 1 per ResolveMCPCall", func(t *testing.T) {
		store1 := attest.NewMemoryStore(cfg.AttestationTTL)
		store2 := attest.NewMemoryStore(cfg.AttestationTTL)
		ts2 := startReplicaPeer(store2)

		peerClient1, err := peer.NewClient(cfg, staticPeerList{ts2.Listener.Addr().String()}, reloader, peer.WithLogger(logger))
		if err != nil {
			t.Fatalf("peerClient1: %v", err)
		}
		attestor1, _ := identity.NewOutOfBandHookAttestor(cfg, tr, podReader, podReader, store1,
			identity.WithPeerClient(peerClient1),
			identity.WithLogger(logger),
		)
		attestor2, _ := identity.NewOutOfBandHookAttestor(cfg, tr, podReader, podReader, store2, identity.WithLogger(logger))

		// Same pod A attests once on Replica 1 and once on Replica 2.
		doAttest(attestor1, "agent-a-jwt", reqBody)
		doAttest(attestor2, "agent-a-jwt", reqBody)

		c1, err := attestor1.ResolveMCPCall(ctx, httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", mcpArgs)
		if err != nil || c1.PodUID != "uid-agent-a" {
			t.Fatalf("first ResolveMCPCall failed: caller=%+v err=%v", c1, err)
		}
		c2, err := attestor1.ResolveMCPCall(ctx, httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", mcpArgs)
		if err != nil || c2.PodUID != "uid-agent-a" {
			t.Fatalf("second ResolveMCPCall failed (first call must not destroy second): caller=%+v err=%v", c2, err)
		}
		if _, err := attestor1.ResolveMCPCall(ctx, httptest.NewRequest(http.MethodPost, "/mcp", nil), "request_network_access", mcpArgs); !errors.Is(err, attest.ErrNotFound) {
			t.Fatalf("third ResolveMCPCall err = %v, want ErrNotFound", err)
		}
	})
}

type staticPeerList []string

func (s staticPeerList) Discover(_ context.Context) ([]string, error) {
	return s, nil
}

// writeTestCertBundle mints a DNS-SAN-only leaf cert (zero IP SANs) matching
// the deploy/helm peer chain on the CNSA 2.0 ML-DSA-87 baseline (ADR 0013).
func writeTestCertBundle(t *testing.T) string {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "karinokagi-peer.karinokagi.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"karinokagi-peer.karinokagi.svc"},
		IPAddresses:  nil,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("leaf key marshal: %v", err)
	}

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	return dir
}
