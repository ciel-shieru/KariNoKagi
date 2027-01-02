package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/review/llm"
	"karinokagi.jjgadgets.tech/internal/validation"
)

const (
	testPodAUID = types.UID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	testPodAID  = "11111111-1111-4111-8111-111111111111"
	testPodBUID = types.UID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	testPodBID  = "22222222-2222-4222-8222-222222222222"
)

type stubResolver struct {
	mu           sync.Mutex
	caller       *identity.VerifiedCaller
	err          error
	directCaller *identity.VerifiedCaller
	directErr    error
	lastTool     string
	lastRawArgs  json.RawMessage
	lastReq      *http.Request
	calls        int
}

func (r *stubResolver) ResolveMCPCall(_ context.Context, req *http.Request, toolName string, rawArgs json.RawMessage) (*identity.VerifiedCaller, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.lastTool = toolName
	r.lastRawArgs = slices.Clone(rawArgs)
	r.lastReq = req
	if r.err != nil {
		return nil, r.err
	}
	if r.caller == nil {
		return nil, identity.ErrUnauthenticated
	}
	cp := *r.caller
	return &cp, nil
}

func (r *stubResolver) ResolveDirectToken(_ context.Context, _ string) (*identity.VerifiedCaller, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.directErr != nil {
		return nil, r.directErr
	}
	if r.directCaller == nil {
		return nil, identity.ErrUnauthenticated
	}
	cp := *r.directCaller
	return &cp, nil
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type stubLLMReviewer struct {
	mu        sync.Mutex
	decision  llm.Decision
	lastInput llm.ReviewInput
	calls     int
}

func (l *stubLLMReviewer) Review(_ context.Context, input llm.ReviewInput) llm.Decision {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	l.lastInput = input
	return l.decision
}

type stubPromptCleaner struct {
	mu      sync.Mutex
	store   *attest.PromptStore
	deleted []types.UID
}

func (c *stubPromptCleaner) DeletePromptAll(_ context.Context, narUID types.UID) {
	c.mu.Lock()
	c.deleted = append(c.deleted, narUID)
	c.mu.Unlock()
	if c.store != nil {
		c.store.Delete(narUID)
	}
}

func (c *stubPromptCleaner) deletedUIDs() []types.UID {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.deleted)
}

type fakeRevoker struct {
	mu             sync.Mutex
	k8sClient      client.Client
	now            func() time.Time
	sessionRevoked []sessionRevokeCall
	sessionCount   int
	sessionErr     error
	reqErr         error
}

type sessionRevokeCall struct {
	Namespace string
	PodUID    types.UID
	SessionID string
	Mode      v1alpha1.ValidityMode
}

func (f *fakeRevoker) RevokeRequest(ctx context.Context, namespace string, podUID types.UID, requestName string, reason v1alpha1.TerminationReason) (*v1alpha1.NetworkAccessRequest, error) {
	f.mu.Lock()
	reqErr := f.reqErr
	f.mu.Unlock()
	if reqErr != nil {
		return nil, reqErr
	}
	var nar v1alpha1.NetworkAccessRequest
	if err := f.k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: requestName}, &nar); err != nil {
		return nil, err
	}
	if nar.Spec.SourcePod.UID != podUID {
		return nil, errors.New("forbidden: request belongs to another pod")
	}
	now := metav1.NewTime(f.now().UTC())
	nar.Status.Phase = v1alpha1.PhaseRevoked
	nar.Status.PolicyApplied = false
	nar.Status.TerminationReason = reason
	nar.Status.TerminatedAt = &now
	if err := f.k8sClient.Status().Update(ctx, &nar); err != nil {
		return nil, err
	}
	return &nar, nil
}

func (f *fakeRevoker) RevokeSession(_ context.Context, namespace string, podUID types.UID, sessionID string, mode v1alpha1.ValidityMode) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessionRevoked = append(f.sessionRevoked, sessionRevokeCall{
		Namespace: namespace,
		PodUID:    podUID,
		SessionID: sessionID,
		Mode:      mode,
	})
	if f.sessionErr != nil {
		return 0, f.sessionErr
	}
	return f.sessionCount, nil
}

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 to scheme: %v", err)
	}
	if err := networkingv1.AddToScheme(scheme); err != nil {
		t.Fatalf("add networkingv1 to scheme: %v", err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("add v1alpha1 to scheme: %v", err)
	}
	return scheme
}

func newTestFakeClient(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) client.WithWatch {
	t.Helper()
	var uidSeq atomic.Int64
	baseCreate := funcs.Create
	funcs.Create = func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if nar, ok := obj.(*v1alpha1.NetworkAccessRequest); ok {
			if nar.UID == "" {
				n := uidSeq.Add(1)
				nar.UID = types.UID(fmt.Sprintf("00000000-0000-4000-8000-%012d", n))
			}
			if nar.CreationTimestamp.IsZero() {
				nar.CreationTimestamp = metav1.NewTime(time.Now().UTC())
			}
		}
		if baseCreate != nil {
			return baseCreate(ctx, c, obj, opts...)
		}
		return c.Create(ctx, obj, opts...)
	}

	return fake.NewClientBuilder().
		WithScheme(newTestScheme(t)).
		WithStatusSubresource(&v1alpha1.NetworkAccessRequest{}).
		WithInterceptorFuncs(funcs).
		WithObjects(objs...).
		Build()
}

func newTestConfig(t *testing.T, mutate func(*config.Config)) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.AuthorizedSubjectsRaw = []string{"agents:agent-sa"}
	cfg.NetworkPolicyKind = config.PolicyKindKubernetes
	cfg.ValidityMode = config.ValidityModeTurn
	cfg.DefaultGrantTTL = 15 * time.Minute
	cfg.MaxGrantTTL = 45 * time.Minute
	cfg.ReviewMode = config.ReviewModeAlert
	cfg.ReviewTimeout = 3 * time.Second
	cfg.AuditRetention = 24 * time.Hour
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate test config: %v", err)
	}
	return cfg
}

func newTestValidator(t *testing.T, cfg *config.Config, k8sClient client.Client) *validation.Validator {
	t.Helper()
	backend, err := policy.NewBackend(cfg)
	if err != nil {
		t.Fatalf("new policy backend: %v", err)
	}
	v, err := validation.NewValidator(cfg, backend, k8sClient)
	if err != nil {
		t.Fatalf("new validator: %v", err)
	}
	return v
}

func connectTestMCPClient(t *testing.T, srv *Server, extraOpts ...*mcp.ClientOptions) (*mcp.ClientSession, func()) {
	t.Helper()
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)

	var opts *mcp.ClientOptions
	if len(extraOpts) > 0 {
		opts = extraOpts[0]
	}
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, opts)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + PathMCP,
		DisableStandaloneSSE: true,
	}
	session, err := mcpClient.Connect(t.Context(), transport, nil)
	if err != nil {
		ts.Close()
		t.Fatalf("connect MCP client: %v", err)
	}
	cleanup := func() {
		_ = session.Close()
		ts.Close()
	}
	return session, cleanup
}

func extractTextResult(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res == nil {
		t.Fatal("CallToolResult is nil")
	}
	if len(res.Content) == 0 {
		t.Fatal("CallToolResult has empty Content")
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected *mcp.TextContent, got %T", res.Content[0])
	}
	return tc.Text
}

func TestNewServerValidation(t *testing.T) {
	cfg := newTestConfig(t, nil)
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	val := newTestValidator(t, cfg, k8sClient)
	res := &stubResolver{}
	ps := attest.NewPromptStore()
	rev := &fakeRevoker{k8sClient: k8sClient, now: time.Now}

	cases := []struct {
		name string
		deps Dependencies
	}{
		{name: "nil config", deps: Dependencies{K8sClient: k8sClient, Resolver: res, Validator: val, PromptStore: ps, Revoker: rev}},
		{name: "nil k8s client", deps: Dependencies{Config: cfg, Resolver: res, Validator: val, PromptStore: ps, Revoker: rev}},
		{name: "nil resolver", deps: Dependencies{Config: cfg, K8sClient: k8sClient, Validator: val, PromptStore: ps, Revoker: rev}},
		{name: "nil validator", deps: Dependencies{Config: cfg, K8sClient: k8sClient, Resolver: res, PromptStore: ps, Revoker: rev}},
		{name: "nil prompt store", deps: Dependencies{Config: cfg, K8sClient: k8sClient, Resolver: res, Validator: val, Revoker: rev}},
		{name: "nil revoker", deps: Dependencies{Config: cfg, K8sClient: k8sClient, Resolver: res, Validator: val, PromptStore: ps}},
		{
			name: "llm mode requires llm reviewer",
			deps: Dependencies{
				Config: newTestConfig(t, func(c *config.Config) {
					c.ReviewMode = config.ReviewModeLLM
					c.LLMBaseURL = "https://127.0.0.1:8000/v1"
					c.LLMModel = "test-model"
					// P8: REVIEW_MODE=llm requires a human notifier at Validate; this
					// subtest targets the missing-LLMReviewer rejection, not notifier
					// wiring, so satisfy the new contract.
					c.WebhookURL = "https://hooks.example.test/karinokagi"
				}),
				K8sClient:   k8sClient,
				Resolver:    res,
				Validator:   val,
				PromptStore: ps,
				Revoker:     rev,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewServer(tc.deps); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestListToolsExactNamesAndDynamicSchema(t *testing.T) {
	cfg := newTestConfig(t, func(c *config.Config) {
		c.ValidityMode = config.ValidityModeSession
		c.MaxGrantTTL = 2 * time.Hour
		c.DefaultGrantTTL = 20 * time.Minute
	})
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	srv, err := NewServer(Dependencies{
		Config:      cfg,
		K8sClient:   k8sClient,
		Resolver:    &stubResolver{},
		Validator:   newTestValidator(t, cfg, k8sClient),
		PromptStore: attest.NewPromptStore(),
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: time.Now},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	listed, err := session.ListTools(t.Context(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	expectedNames := []string{
		"list_active_network_access",
		"list_denied_network_access",
		"list_expired_network_access",
		"request_network_access",
		"revoke_network_access",
	}

	gotNames := make([]string, 0, len(listed.Tools))
	byName := make(map[string]*mcp.Tool, len(listed.Tools))
	for _, tool := range listed.Tools {
		gotNames = append(gotNames, tool.Name)
		byName[tool.Name] = tool
		if strings.HasPrefix(tool.Name, "karinokagi_") {
			t.Errorf("tool %q must NOT have karinokagi_ prefix", tool.Name)
		}
		schemaMap, ok := tool.InputSchema.(map[string]any)
		if !ok {
			t.Fatalf("tool %q InputSchema is %T, want map[string]any", tool.Name, tool.InputSchema)
		}
		if ap, exists := schemaMap["additionalProperties"]; !exists || ap != false {
			t.Errorf("tool %q InputSchema additionalProperties = %v (exists=%v), want false", tool.Name, ap, exists)
		}
	}
	slices.Sort(gotNames)
	if !slices.Equal(gotNames, expectedNames) {
		t.Fatalf("listed tools = %v, want %v", gotNames, expectedNames)
	}

	reqTool := byName["request_network_access"]
	wantBatchingNote := "You may batch multiple destinations and ports in a single request to reduce operator review fatigue, but batched requests are approved or denied atomically; if a grouped request is denied because one target is disallowed, retry with individual requests for only the needed targets."
	for _, needle := range []string{"2h0m0s", "session", wantBatchingNote} {
		if !strings.Contains(reqTool.Description, needle) {
			t.Errorf("request_network_access description missing %q; got %q", needle, reqTool.Description)
		}
	}

	schemaMap := reqTool.InputSchema.(map[string]any)
	props := schemaMap["properties"].(map[string]any)
	durProp := props["duration"].(map[string]any)
	durDesc, _ := durProp["description"].(string)
	for _, needle := range []string{"2h0m0s", "session"} {
		if !strings.Contains(durDesc, needle) {
			t.Errorf("duration description missing %q; got %q", needle, durDesc)
		}
	}

	destProp := props["destination"].(map[string]any)
	if destProp["minProperties"] != float64(1) || destProp["maxProperties"] != float64(1) || destProp["additionalProperties"] != false {
		t.Errorf("destination schema constraints invalid: %#v", destProp)
	}
	if _, ok := props["_attestation_id"]; !ok {
		t.Errorf("request_network_access schema missing reserved _attestation_id property")
	}
}

func TestRequestNetworkAccessValidationDenialAndListDenied(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	cfg := newTestConfig(t, func(c *config.Config) {
		c.NetworkPolicyKind = config.PolicyKindKubernetes
		c.ValidityMode = config.ValidityModeTTL
	})
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	resolver := &stubResolver{
		caller: &identity.VerifiedCaller{
			Namespace:      "agents",
			PodName:        "agent-a",
			PodUID:         testPodAUID,
			PodID:          testPodAID,
			ServiceAccount: "agent-sa",
			SessionID:      "sess-1",
		},
	}

	srv, err := NewServer(Dependencies{
		Config:      cfg,
		K8sClient:   k8sClient,
		Resolver:    resolver,
		Validator:   newTestValidator(t, cfg, k8sClient),
		PromptStore: attest.NewPromptStore(),
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	// Stage 1: FQDN on kubernetes backend MUST return exact verbatim message and record Denied CR.
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "Fetch docs from example.com",
			"destination": map[string]any{
				"fqdn": map[string]any{"hostnames": []string{"example.com"}},
			},
			"ports": []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	if err != nil {
		t.Fatalf("CallTool request_network_access: %v", err)
	}
	if res.IsError {
		t.Fatalf("expected structured deny output (IsError=false), got IsError=true: %s", extractTextResult(t, res))
	}

	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
		t.Fatalf("unmarshal tool result: %v", err)
	}
	if out.Action != "deny" {
		t.Fatalf("action = %q, want deny", out.Action)
	}
	if out.Justification != validation.ErrFQDNNotSupportedMessage {
		t.Fatalf("justification = %q, want exact %q", out.Justification, validation.ErrFQDNNotSupportedMessage)
	}
	if out.ValidityMode != v1alpha1.ValidityModeTTL {
		t.Fatalf("validity_mode = %q, want ttl", out.ValidityMode)
	}
	if out.ExpiresAt != nil {
		t.Fatalf("expires_at = %v, want nil on deny", out.ExpiresAt)
	}

	// Invalid duration MUST also record a code-validator Denied NAR with "invalid request: ...".
	resDur, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "Reach public IP",
			"duration":      "not-a-duration",
			"destination": map[string]any{
				"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}},
			},
			"ports": []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	if err != nil {
		t.Fatalf("CallTool invalid duration: %v", err)
	}
	var outDur RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, resDur)), &outDur); err != nil {
		t.Fatalf("unmarshal duration deny result: %v", err)
	}
	if outDur.Action != "deny" || !strings.HasPrefix(outDur.Justification, "invalid request: ") {
		t.Fatalf("duration deny output = %+v, want deny with invalid request prefix", outDur)
	}

	// Both denials MUST be visible via list_denied_network_access with reviewer_source == "code-validator".
	deniedRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "list_denied_network_access",
		Arguments: map[string]any{"limit": 10},
	})
	if err != nil {
		t.Fatalf("CallTool list_denied_network_access: %v", err)
	}
	if deniedRes.IsError {
		t.Fatalf("list_denied_network_access returned IsError: %s", extractTextResult(t, deniedRes))
	}
	var deniedList ListDeniedResult
	if err := json.Unmarshal([]byte(extractTextResult(t, deniedRes)), &deniedList); err != nil {
		t.Fatalf("unmarshal list_denied: %v", err)
	}
	if len(deniedList.Denied) != 2 {
		t.Fatalf("len(denied) = %d, want 2", len(deniedList.Denied))
	}
	for _, item := range deniedList.Denied {
		if item.ReviewerSource != "code-validator" {
			t.Errorf("reviewer_source = %q, want code-validator", item.ReviewerSource)
		}
	}

	// Unknown/forged fields (like sourcePod) MUST be rejected fail-closed!
	forgedRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "Try forging sourcePod",
			"sourcePod":     map[string]any{"uid": string(testPodBUID)},
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	if err != nil {
		t.Fatalf("CallTool forged field: %v", err)
	}
	if !forgedRes.IsError {
		t.Fatalf("expected IsError=true for unknown forged sourcePod field, got %s", extractTextResult(t, forgedRes))
	}
}

func TestRequestNetworkAccessLLMAllowDenyAndAskHuman(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	const secretPrompt = "SUPER_SECRET_USER_PROMPT_DO_NOT_LEAK_12345"

	t.Run("llm allow waits for PolicyApplied and clamps TTL", func(t *testing.T) {
		var logBuf syncBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		cfg := newTestConfig(t, func(c *config.Config) {
			c.ReviewMode = config.ReviewModeLLM
			c.LLMBaseURL = "https://127.0.0.1:8000/v1"
			c.LLMModel = "test-model"
			c.ValidityMode = config.ValidityModeTTL
			c.MaxGrantTTL = 30 * time.Minute
			c.DefaultGrantTTL = 10 * time.Minute
			c.WebhookURL = "https://hooks.example.test/karinokagi" // P8-stable Validate: llm mode requires a human notifier
		})

		var createdName atomic.Value
		k8sClient := newTestFakeClient(t, interceptor.Funcs{})
		watcher := NewClientNARWatcher(k8sClient, WithPollInterval(10*time.Millisecond))

		llmStub := &stubLLMReviewer{
			decision: llm.Decision{
				Action:        llm.ActionAllow,
				ReasonCode:    llm.ReasonCodeTaskCorroborated,
				Justification: "Matches user request to query 1.1.1.1:443.",
				Items: []llm.ItemAssessment{{
					ItemID:      "item-1",
					TaskSupport: llm.TaskSupportNecessaryInference,
					PolicyRisk:  llm.PolicyRiskSafe,
					Purpose:     "query DNS over HTTPS",
					Risk:        "low",
				}},
			},
		}
		resolver := &stubResolver{
			caller: &identity.VerifiedCaller{
				Namespace:      "agents",
				PodName:        "agent-a",
				PodUID:         testPodAUID,
				PodID:          testPodAID,
				ServiceAccount: "agent-sa",
				SessionID:      "sess-llm",
				UserPrompt:     secretPrompt,
			},
		}

		srv, err := NewServer(Dependencies{
			Config:             cfg,
			K8sClient:          k8sClient,
			Resolver:           resolver,
			Validator:          newTestValidator(t, cfg, k8sClient),
			LLMReviewer:        llmStub,
			PromptStore:        attest.NewPromptStore(),
			Revoker:            &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
			Watcher:            watcher,
			Logger:             logger,
			Clock:              func() time.Time { return now },
			PolicyApplyTimeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		session, cleanup := connectTestMCPClient(t, srv)
		defer cleanup()

		// Background simulated leader reconciler marks PolicyApplied=true once Approved CR appears.
		doneReconcile := make(chan struct{})
		go func() {
			defer close(doneReconcile)
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				var list v1alpha1.NetworkAccessRequestList
				if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err == nil {
					for i := range list.Items {
						nar := &list.Items[i]
						if nar.Status.Phase == v1alpha1.PhaseApproved && !nar.Status.PolicyApplied {
							createdName.Store(nar.Name)
							nar.Status.PolicyApplied = true
							_ = k8sClient.Status().Update(t.Context(), nar)
							watcher.Notify(client.ObjectKeyFromObject(nar))
							return
						}
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()

		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "request_network_access",
			Arguments: map[string]any{
				"justification": "Query DNS over HTTPS",
				"duration":      "2h", // exceeds MaxGrantTTL (30m) -> must clamp to 30m
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
		})
		<-doneReconcile
		if err != nil {
			t.Fatalf("CallTool: %v", err)
		}
		if res.IsError {
			t.Fatalf("unexpected IsError: %s", extractTextResult(t, res))
		}

		var out RequestNetworkAccessResult
		if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out.Action != "allow" {
			t.Fatalf("action = %q, want allow", out.Action)
		}
		if out.ExpiresAt == nil || !out.ExpiresAt.Equal(now.Add(30*time.Minute)) {
			t.Fatalf("expires_at = %v, want %v (clamped to MAX_GRANT_TTL)", out.ExpiresAt, now.Add(30*time.Minute))
		}
		if llmStub.lastInput.UserPrompt != secretPrompt {
			t.Errorf("LLM reviewer did not receive verified UserPrompt")
		}
		if strings.Contains(logBuf.String(), secretPrompt) {
			t.Errorf("CRITICAL: user_prompt leaked into logs!")
		}

		// Verify NAR CR contains zero trace of secretPrompt and has server-verified SourcePod.
		var stored v1alpha1.NetworkAccessRequest
		if err := k8sClient.Get(t.Context(), client.ObjectKey{Namespace: "agents", Name: out.RequestID}, &stored); err != nil {
			t.Fatalf("get stored NAR: %v", err)
		}
		rawCR, _ := json.Marshal(stored)
		if strings.Contains(string(rawCR), secretPrompt) {
			t.Fatalf("CRITICAL: user_prompt persisted into NetworkAccessRequest CR!")
		}
		if stored.Spec.SourcePod.UID != testPodAUID || stored.Spec.SourcePod.PodID != testPodAID {
			t.Errorf("stored SourcePod = %+v, want PodA", stored.Spec.SourcePod)
		}
	})

	t.Run("llm deny records Denied CR", func(t *testing.T) {
		cfg := newTestConfig(t, func(c *config.Config) {
			c.ReviewMode = config.ReviewModeLLM
			c.LLMBaseURL = "https://127.0.0.1:8000/v1"
			c.LLMModel = "test-model"
			c.WebhookURL = "https://hooks.example.test/karinokagi" // P8-stable Validate: llm mode requires a human notifier
		})
		k8sClient := newTestFakeClient(t, interceptor.Funcs{})
		srv, err := NewServer(Dependencies{
			Config:    cfg,
			K8sClient: k8sClient,
			Resolver: &stubResolver{caller: &identity.VerifiedCaller{
				Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
			}},
			Validator: newTestValidator(t, cfg, k8sClient),
			LLMReviewer: &stubLLMReviewer{decision: llm.Decision{
				Action:        llm.ActionDeny,
				ReasonCode:    llm.ReasonCodeExfiltrationOrSecretRisk,
				Justification: "Exfiltration destination not corroborated by user prompt.",
				Items: []llm.ItemAssessment{{
					ItemID:      "item-1",
					TaskSupport: llm.TaskSupportUnsupported,
					PolicyRisk:  llm.PolicyRiskProhibited,
					Purpose:     "upload archive",
					Risk:        "exfiltration",
				}},
			}},
			PromptStore: attest.NewPromptStore(),
			Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
			Clock:       func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		session, cleanup := connectTestMCPClient(t, srv)
		defer cleanup()

		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "request_network_access",
			Arguments: map[string]any{
				"justification": "Upload archive",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
		})
		if err != nil {
			t.Fatalf("CallTool: %v", err)
		}
		var out RequestNetworkAccessResult
		if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out.Action != "deny" || out.Justification != llm.StaticReasonForCode(llm.ReasonCodeExfiltrationOrSecretRisk) {
			t.Fatalf("unexpected deny output: %+v", out)
		}
		var nar v1alpha1.NetworkAccessRequest
		if err := k8sClient.Get(t.Context(), client.ObjectKey{Namespace: "agents", Name: out.RequestID}, &nar); err != nil {
			t.Fatalf("get NAR: %v", err)
		}
		if nar.Status.Phase != v1alpha1.PhaseDenied || nar.Status.Reviewer != "llm" {
			t.Fatalf("NAR status = %+v, want Denied/llm", nar.Status)
		}
	})

	t.Run("llm ask-human stages RAM prompt BEFORE PendingReview and wipes immediately", func(t *testing.T) {
		var logBuf syncBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		cfg := newTestConfig(t, func(c *config.Config) {
			c.ReviewMode = config.ReviewModeLLM
			c.LLMBaseURL = "https://127.0.0.1:8000/v1"
			c.LLMModel = "test-model"
			c.ReviewTimeout = 3 * time.Second
			c.WebhookURL = "https://hooks.example.test/karinokagi" // P8-stable Validate: llm mode requires a human notifier
		})

		promptStore := attest.NewPromptStore()
		cleaner := &stubPromptCleaner{store: promptStore}

		// Assert race-free ordering: when Status().Update transitions to PendingReview,
		// user_prompt MUST ALREADY be present in promptStore!
		var promptPresentAtPendingReview atomic.Bool
		var sawEmptyPhaseOnCreate atomic.Bool
		var capturedUID atomic.Value
		var capturedEscalation atomic.Value

		k8sClient := newTestFakeClient(t, interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if nar, ok := obj.(*v1alpha1.NetworkAccessRequest); ok {
					if nar.Status.Phase == "" {
						sawEmptyPhaseOnCreate.Store(true)
					}
				}
				return c.Create(ctx, obj, opts...)
			},
			SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if nar, ok := obj.(*v1alpha1.NetworkAccessRequest); ok && nar.Status.Phase == v1alpha1.PhasePendingReview {
					capturedUID.Store(nar.UID)
					capturedEscalation.Store(nar.Status.LLMEscalationReason)
					if got, ok := promptStore.Get(nar.UID); ok && got == secretPrompt {
						promptPresentAtPendingReview.Store(true)
					}
				}
				return c.Status().Update(ctx, obj, opts...)
			},
		})

		watcher := NewClientNARWatcher(k8sClient, WithPollInterval(10*time.Millisecond))
		srv, err := NewServer(Dependencies{
			Config:    cfg,
			K8sClient: k8sClient,
			Resolver: &stubResolver{caller: &identity.VerifiedCaller{
				Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1", UserPrompt: secretPrompt,
			}},
			Validator: newTestValidator(t, cfg, k8sClient),
			LLMReviewer: &stubLLMReviewer{decision: llm.Decision{
				Action:        llm.ActionAskHuman,
				ReasonCode:    llm.ReasonCodeAmbiguousTaskOrEvidence,
				Justification: "Ambiguous egress target; needs human confirmation.",
				Items: []llm.ItemAssessment{{
					ItemID:      "item-1",
					TaskSupport: llm.TaskSupportUncertain,
					PolicyRisk:  llm.PolicyRiskUncertain,
					Purpose:     "external API",
					Risk:        "ambiguous",
				}},
			}},
			PromptStore:      promptStore,
			PromptCleaner:    cleaner,
			Revoker:          &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
			Watcher:          watcher,
			Logger:           logger,
			Clock:            func() time.Time { return now },
			ProgressInterval: 25 * time.Millisecond,
			// P8: escalation availability mirrors WireManager's constructed-notifier
			// wiring; this subtest exercises the successful ask-human flow, which
			// requires an available escalation path.
			HumanEscalationAvailable: true,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		var progressCount atomic.Int32
		session, cleanup := connectTestMCPClient(t, srv, &mcp.ClientOptions{
			ProgressNotificationHandler: func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
				if req.Params.ProgressToken == "tok-human-1" {
					progressCount.Add(1)
				}
			},
		})
		defer cleanup()

		// Simulate human reviewer approving + reconciler applying policy after 80ms so SSE progress fires.
		doneHuman := make(chan struct{})
		go func() {
			defer close(doneHuman)
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				var list v1alpha1.NetworkAccessRequestList
				if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err == nil {
					for i := range list.Items {
						nar := &list.Items[i]
						if nar.Status.Phase == v1alpha1.PhasePendingReview {
							time.Sleep(80 * time.Millisecond)
							granted := metav1.NewTime(now)
							expires := metav1.NewTime(now.Add(cfg.MaxGrantTTL))
							nar.Status.Phase = v1alpha1.PhaseApproved
							nar.Status.Reviewer = "human:web"
							nar.Status.DecisionReason = "Approved by operator."
							nar.Status.GrantedAt = &granted
							nar.Status.ExpiresAt = &expires
							nar.Status.PolicyApplied = true
							_ = k8sClient.Status().Update(t.Context(), nar)
							watcher.Notify(client.ObjectKeyFromObject(nar))
							return
						}
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()

		params := &mcp.CallToolParams{
			Name: "request_network_access",
			Arguments: map[string]any{
				"justification": "Need external API",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
		}
		params.SetProgressToken("tok-human-1")
		res, err := session.CallTool(t.Context(), params)
		<-doneHuman
		if err != nil {
			t.Fatalf("CallTool ask-human: %v", err)
		}
		if res.IsError {
			t.Fatalf("unexpected IsError: %s", extractTextResult(t, res))
		}

		var out RequestNetworkAccessResult
		if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out.Action != "allow" || out.Justification != "Approved by operator." {
			t.Fatalf("unexpected output: %+v", out)
		}
		if !sawEmptyPhaseOnCreate.Load() {
			t.Error("CR was NOT created with empty initial Phase before PromptStore.Put")
		}
		if !promptPresentAtPendingReview.Load() {
			t.Error("user_prompt was NOT staged in PromptStore BEFORE PhasePendingReview status update")
		}
		if gotEsc, _ := capturedEscalation.Load().(string); gotEsc != llm.StaticReasonForCode(llm.ReasonCodeAmbiguousTaskOrEvidence) {
			t.Errorf("LLMEscalationReason = %q, want static %q", gotEsc, llm.StaticReasonForCode(llm.ReasonCodeAmbiguousTaskOrEvidence))
		}
		uid, _ := capturedUID.Load().(types.UID)
		if _, stillPresent := promptStore.Get(uid); stillPresent {
			t.Fatalf("CRITICAL: user_prompt was NOT wiped from RAM after decision!")
		}
		deleted := cleaner.deletedUIDs()
		if len(deleted) != 1 || deleted[0] != uid {
			t.Errorf("PromptCleaner.DeletePromptAll calls = %v, want single call [%q]", deleted, uid)
		}
		if progressCount.Load() == 0 {
			t.Errorf("expected >= 1 SSE progress notification while waiting for human review")
		}
		if strings.Contains(logBuf.String(), secretPrompt) {
			t.Errorf("CRITICAL: user_prompt leaked into logs!")
		}
	})
}

func TestAlertModePromptWipedOnCancelAndFailClosedWhenPolicyNeverApplied(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	const secretPrompt = "PRIVATE_CANCEL_TEST_PROMPT_999"

	cfg := newTestConfig(t, func(c *config.Config) {
		c.ReviewMode = config.ReviewModeAlert
		c.ReviewTimeout = 5 * time.Second
	})
	promptStore := attest.NewPromptStore()
	cleaner := &stubPromptCleaner{store: promptStore}
	pendingReached := make(chan types.UID, 1)

	k8sClient := newTestFakeClient(t, interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			err := c.Status().Update(ctx, obj, opts...)
			if err == nil {
				if nar, ok := obj.(*v1alpha1.NetworkAccessRequest); ok && nar.Status.Phase == v1alpha1.PhasePendingReview {
					select {
					case pendingReached <- nar.UID:
					default:
					}
				}
			}
			return err
		},
	})

	srv, err := NewServer(Dependencies{
		Config:    cfg,
		K8sClient: k8sClient,
		Resolver: &stubResolver{caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1", UserPrompt: secretPrompt,
		}},
		Validator:         newTestValidator(t, cfg, k8sClient),
		PromptStore:       promptStore,
		PromptCleaner:     cleaner,
		Revoker:           &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Clock:             func() time.Time { return now },
		WatchPollInterval: 10 * time.Millisecond,
		// P8: WireManager guarantees a constructed notifier for alert mode at
		// startup; simulate that production guarantee so the review reaches
		// runHumanReview's PendingReview path.
		HumanEscalationAvailable: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	callCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() {
		uid := <-pendingReached
		// Confirm prompt is present in RAM while waiting.
		if got, ok := promptStore.Get(uid); !ok || got != secretPrompt {
			t.Errorf("expected prompt in RAM while PendingReview")
		}
		cancel()
	}()

	_, err = session.CallTool(callCtx, &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "Wait for human then cancel",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	if err == nil {
		t.Fatal("expected error when caller cancels during PendingReview")
	}

	// Give server defer a brief moment to run after client disconnect propagation.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(cleaner.deletedUIDs()) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(cleaner.deletedUIDs()) == 0 {
		t.Fatal("expected PromptCleaner.DeletePromptAll to wipe RAM prompt on cancellation")
	}
	for _, uid := range cleaner.deletedUIDs() {
		if _, ok := promptStore.Get(uid); ok {
			t.Fatalf("prompt for UID %q still present in RAM after cancel", uid)
		}
	}
}

func TestStrictCrossPodIsolationAuditRetentionAndRevoke(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	tRecent := metav1.NewTime(now.Add(-10 * time.Minute))
	tOlder := metav1.NewTime(now.Add(-2 * time.Hour))
	tStale := metav1.NewTime(now.Add(-48 * time.Hour)) // outside 24h AUDIT_RETENTION
	tFuture := metav1.NewTime(now.Add(30 * time.Minute))

	dest := v1alpha1.DestinationSpec{CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}}}
	ports := []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}}

	makeNAR := func(name string, podUID types.UID, podID string, phase v1alpha1.RequestPhase, applied bool, reviewer, reason string, termReason v1alpha1.TerminationReason, ts *metav1.Time) *v1alpha1.NetworkAccessRequest {
		nar := &v1alpha1.NetworkAccessRequest{
			ObjectMeta: metav1.ObjectMeta{
				Name:              name,
				Namespace:         "agents",
				CreationTimestamp: *ts,
			},
			Spec: v1alpha1.NetworkAccessRequestSpec{
				SourcePod: v1alpha1.SourcePodRef{
					Name:           "pod-" + name,
					UID:            podUID,
					PodID:          podID,
					ServiceAccount: "agent-sa",
					SessionID:      "sess-1",
				},
				PolicyKind:      v1alpha1.PolicyKindKubernetes,
				ValidityMode:    v1alpha1.ValidityModeTTL,
				Justification:   "justification-" + name,
				DestinationType: v1alpha1.DestinationTypeCIDR,
				Destination:     dest,
				Ports:           ports,
			},
			Status: v1alpha1.NetworkAccessRequestStatus{
				Phase:             phase,
				PolicyApplied:     applied,
				Reviewer:          reviewer,
				DecisionReason:    reason,
				TerminationReason: termReason,
			},
		}
		if phase == v1alpha1.PhaseApproved {
			nar.Status.GrantedAt = ts
			nar.Status.ExpiresAt = &tFuture
		} else {
			nar.Status.TerminatedAt = ts
		}
		return nar
	}

	objs := []client.Object{
		// Pod A active (applied)
		makeNAR("nar-a-active", testPodAUID, testPodAID, v1alpha1.PhaseApproved, true, "llm", "ok", "", &tRecent),
		// Pod A approved but PolicyApplied=false (must NOT appear in list_active)
		makeNAR("nar-a-unapplied", testPodAUID, testPodAID, v1alpha1.PhaseApproved, false, "llm", "pending apply", "", &tRecent),
		// Pod B active (must NEVER be visible to Pod A!)
		makeNAR("nar-b-active", testPodBUID, testPodBID, v1alpha1.PhaseApproved, true, "llm", "ok", "", &tRecent),
		// Pod A denied (recent, older, and outside retention)
		makeNAR("nar-a-denied-older", testPodAUID, testPodAID, v1alpha1.PhaseDenied, false, "human:web", "too broad", "", &tOlder),
		makeNAR("nar-a-denied-recent", testPodAUID, testPodAID, v1alpha1.PhaseDenied, false, "llm", "blocked", "", &tRecent),
		makeNAR("nar-a-denied-stale", testPodAUID, testPodAID, v1alpha1.PhaseDenied, false, "timeout", "timed out", "", &tStale),
		// Pod B denied (must NEVER be visible to Pod A!)
		makeNAR("nar-b-denied", testPodBUID, testPodBID, v1alpha1.PhaseDenied, false, "llm", "secret", "", &tRecent),
		// Pod A expired + revoked + stale
		makeNAR("nar-a-expired", testPodAUID, testPodAID, v1alpha1.PhaseExpired, false, "llm", "ok", v1alpha1.TerminationReasonTTLExpired, &tOlder),
		makeNAR("nar-a-revoked", testPodAUID, testPodAID, v1alpha1.PhaseRevoked, false, "llm", "ok", v1alpha1.TerminationReasonTurnEnded, &tRecent),
		makeNAR("nar-a-expired-stale", testPodAUID, testPodAID, v1alpha1.PhaseExpired, false, "llm", "ok", v1alpha1.TerminationReasonTTLExpired, &tStale),
		// Pod B expired (must NEVER be visible to Pod A!)
		makeNAR("nar-b-expired", testPodBUID, testPodBID, v1alpha1.PhaseExpired, false, "llm", "ok", v1alpha1.TerminationReasonTTLExpired, &tRecent),
	}

	cfg := newTestConfig(t, func(c *config.Config) {
		c.AuditRetention = 24 * time.Hour
	})
	k8sClient := newTestFakeClient(t, interceptor.Funcs{}, objs...)
	revoker := &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }}
	resolver := &stubResolver{
		caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "sess-1",
		},
	}

	srv, err := NewServer(Dependencies{
		Config:      cfg,
		K8sClient:   k8sClient,
		Resolver:    resolver,
		Validator:   newTestValidator(t, cfg, k8sClient),
		PromptStore: attest.NewPromptStore(),
		Revoker:     revoker,
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	// 1. list_active_network_access -> only nar-a-active
	activeRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "list_active_network_access",
		Arguments: map[string]any{},
	})
	if err != nil || activeRes.IsError {
		t.Fatalf("list_active failed: err=%v res=%+v", err, activeRes)
	}
	var activeOut ListActiveResult
	if err := json.Unmarshal([]byte(extractTextResult(t, activeRes)), &activeOut); err != nil {
		t.Fatalf("unmarshal active: %v", err)
	}
	if len(activeOut.Grants) != 1 || activeOut.Grants[0].RequestID != "nar-a-active" {
		t.Fatalf("active grants = %+v, want only nar-a-active", activeOut.Grants)
	}

	// 2. list_denied_network_access -> only Pod A within retention, newest-first
	deniedRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "list_denied_network_access",
		Arguments: map[string]any{"limit": 10},
	})
	if err != nil || deniedRes.IsError {
		t.Fatalf("list_denied failed: err=%v res=%+v", err, deniedRes)
	}
	var deniedOut ListDeniedResult
	if err := json.Unmarshal([]byte(extractTextResult(t, deniedRes)), &deniedOut); err != nil {
		t.Fatalf("unmarshal denied: %v", err)
	}
	if len(deniedOut.Denied) != 2 || deniedOut.Denied[0].RequestID != "nar-a-denied-recent" || deniedOut.Denied[1].RequestID != "nar-a-denied-older" {
		t.Fatalf("denied = %+v, want [nar-a-denied-recent, nar-a-denied-older]", deniedOut.Denied)
	}

	// Limit clamping / out-of-range rejection
	badLimitRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "list_denied_network_access",
		Arguments: map[string]any{"limit": 101},
	})
	if err != nil || !badLimitRes.IsError {
		t.Fatalf("expected IsError=true for limit=101, err=%v res=%+v", err, badLimitRes)
	}

	// 3. list_expired_network_access -> Pod A Expired + Revoked within retention, newest-first
	expRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "list_expired_network_access",
		Arguments: map[string]any{},
	})
	if err != nil || expRes.IsError {
		t.Fatalf("list_expired failed: err=%v res=%+v", err, expRes)
	}
	var expOut ListExpiredResult
	if err := json.Unmarshal([]byte(extractTextResult(t, expRes)), &expOut); err != nil {
		t.Fatalf("unmarshal expired: %v", err)
	}
	if len(expOut.Expired) != 2 || expOut.Expired[0].RequestID != "nar-a-revoked" || expOut.Expired[1].RequestID != "nar-a-expired" {
		t.Fatalf("expired = %+v, want [nar-a-revoked, nar-a-expired]", expOut.Expired)
	}

	// 4. revoke_network_access: Pod A MUST NOT revoke Pod B's grant!
	crossRevokeRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "revoke_network_access",
		Arguments: map[string]any{"request_id": "nar-b-active"},
	})
	if err != nil {
		t.Fatalf("cross-pod revoke transport error: %v", err)
	}
	if !crossRevokeRes.IsError {
		t.Fatalf("expected IsError=true on cross-pod revocation, got %s", extractTextResult(t, crossRevokeRes))
	}

	// 5. revoke_network_access: Pod A CAN revoke its own grant
	ownRevokeRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "revoke_network_access",
		Arguments: map[string]any{"request_id": "nar-a-active"},
	})
	if err != nil || ownRevokeRes.IsError {
		t.Fatalf("own revoke failed: err=%v res=%+v", err, ownRevokeRes)
	}
	var revOut RevokeNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, ownRevokeRes)), &revOut); err != nil {
		t.Fatalf("unmarshal revoke: %v", err)
	}
	if revOut.RequestID != "nar-a-active" || !revOut.Revoked {
		t.Fatalf("revoke output = %+v, want {nar-a-active, true}", revOut)
	}
}

func TestEndToEndVerbatimRawArgsWithRealOutOfBandHookAttestor(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	cfg := newTestConfig(t, nil)

	agentPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "agent-a",
			Namespace: "agents",
			UID:       testPodAUID,
			Labels: map[string]string{
				cfg.LabelKey(config.LabelEnrolledSuffix): "true",
				cfg.LabelKey(config.LabelPodIDSuffix):    testPodAID,
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	k8sClient := newTestFakeClient(t, interceptor.Funcs{}, agentPod)

	tokenReviewer := fakeTokenReviewer{
		fn: func(_ context.Context, tr *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
			if tr.Spec.Token != "valid-agent-jwt" {
				return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}, nil
			}
			return &authenticationv1.TokenReview{
				Status: authenticationv1.TokenReviewStatus{
					Authenticated: true,
					Audiences:     []string{cfg.DomainPrefix},
					User: authenticationv1.UserInfo{
						Username: "system:serviceaccount:agents:agent-sa",
						Extra: map[string]authenticationv1.ExtraValue{
							"authentication.kubernetes.io/pod-name": {"agent-a"},
							"authentication.kubernetes.io/pod-uid":  {string(testPodAUID)},
						},
					},
				},
			}, nil
		},
	}

	attestStore := attest.NewMemoryStore(cfg.AttestationTTL, attest.WithClock(func() time.Time { return now }))
	attestor, err := identity.NewOutOfBandHookAttestor(
		cfg,
		tokenReviewer,
		k8sClient,
		k8sClient,
		attestStore,
		identity.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("NewOutOfBandHookAttestor: %v", err)
	}

	srv, err := NewServer(Dependencies{
		Config:      cfg,
		K8sClient:   k8sClient,
		Resolver:    attestor,
		Validator:   newTestValidator(t, cfg, k8sClient),
		PromptStore: attest.NewPromptStore(),
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/v1/attest", attestor.AttestHandler())
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Step 1: PreToolUse hook calls POST /api/v1/attest without _attestation_id rewriting (hash-matched DeepSeek path).
	toolInput := map[string]any{
		"justification": "Test FQDN on k8s backend via real attestor",
		"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"example.com"}}},
		"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
	}
	attestBody, _ := json.Marshal(map[string]any{
		"tool_name":   "request_network_access",
		"tool_input":  toolInput,
		"session_id":  "sess-e2e",
		"user_prompt": "Check example.com",
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/api/v1/attest", bytes.NewReader(attestBody))
	if err != nil {
		t.Fatalf("new attest request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer valid-agent-jwt")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/v1/attest: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("attest status = %d, body = %s", resp.StatusCode, b)
	}

	// Step 2: MCP client invokes request_network_access with identical arguments (no _attestation_id).
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "deepseek-harness", Version: "1.0"}, nil)
	session, err := mcpClient.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + PathMCP,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect MCP: %v", err)
	}
	defer func() { _ = session.Close() }()

	callRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "request_network_access",
		Arguments: toolInput,
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if callRes.IsError {
		t.Fatalf("CallTool failed attestation unexpectedly: %s", extractTextResult(t, callRes))
	}

	// Step 3: Replay of the same MCP call MUST fail closed (single-use attestation already consumed!).
	replayRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "request_network_access",
		Arguments: toolInput,
	})
	if err != nil {
		t.Fatalf("replay CallTool transport error: %v", err)
	}
	if !replayRes.IsError {
		t.Fatalf("expected single-use attestation replay to fail closed (IsError=true), got %s", extractTextResult(t, replayRes))
	}
}

type fakeTokenReviewer struct {
	fn func(context.Context, *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error)
}

func (f fakeTokenReviewer) Create(ctx context.Context, tr *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	return f.fn(ctx, tr)
}

func TestMCPBodySizeLimitAndHTTPRequestContextPropagation(t *testing.T) {
	cfg := newTestConfig(t, nil)
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	resolver := &stubResolver{
		caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
		},
	}

	srv, err := NewServer(Dependencies{
		Config:          cfg,
		K8sClient:       k8sClient,
		Resolver:        resolver,
		Validator:       newTestValidator(t, cfg, k8sClient),
		PromptStore:     attest.NewPromptStore(),
		Revoker:         &fakeRevoker{k8sClient: k8sClient, now: time.Now},
		MaxMCPBodyBytes: 1024,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Oversized POST /mcp body MUST be rejected with 413 Request Entity Too Large.
	bigBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"` + strings.Repeat("x", 2048) + `"}}`
	httpReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+PathMCP, strings.NewReader(bigBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("POST /mcp oversized: %v", err)
	}
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /mcp status = %d, want 413", httpResp.StatusCode)
	}

	// Normal MCP tool call MUST propagate the non-nil *http.Request to ResolveMCPCall.
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1.0"}, nil)
	session, err := mcpClient.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + PathMCP,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect MCP: %v", err)
	}
	defer func() { _ = session.Close() }()

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "list_active_network_access",
		Arguments: map[string]any{},
	})
	if err != nil || res.IsError {
		t.Fatalf("list_active failed: err=%v res=%+v", err, res)
	}

	resolver.mu.Lock()
	gotReq := resolver.lastReq
	resolver.mu.Unlock()
	if gotReq == nil {
		t.Fatal("expected non-nil *http.Request passed to ResolveMCPCall via HTTP middleware")
	}
	if gotReq.URL.Path != PathMCP {
		t.Errorf("propagated request path = %q, want %q", gotReq.URL.Path, PathMCP)
	}
}

func TestLLMAllowFailClosedWhenPolicyNeverAppliedAndTurnCeiling(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	t.Run("fails closed when PolicyApplied times out", func(t *testing.T) {
		cfg := newTestConfig(t, func(c *config.Config) {
			c.ReviewMode = config.ReviewModeLLM
			c.LLMBaseURL = "https://127.0.0.1:8000/v1"
			c.LLMModel = "test-model"
			c.WebhookURL = "https://hooks.example.test/karinokagi" // P8-stable Validate: llm mode requires a human notifier
		})
		k8sClient := newTestFakeClient(t, interceptor.Funcs{})
		srv, err := NewServer(Dependencies{
			Config:    cfg,
			K8sClient: k8sClient,
			Resolver: &stubResolver{caller: &identity.VerifiedCaller{
				Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
				// Production resolvers stamp request_network_access callers: a
				// non-empty captured prompt stamps Unverified (attestor.go).
				UserPrompt:  "synthetic allow-path prompt",
				PromptTrust: identity.PromptTrustUnverified,
			}},
			Validator:          newTestValidator(t, cfg, k8sClient),
			LLMReviewer:        &stubLLMReviewer{decision: llm.Decision{Action: llm.ActionAllow, ReasonCode: llm.ReasonCodeTaskCorroborated, Justification: "allowed", Items: []llm.ItemAssessment{{ItemID: "item-1", TaskSupport: llm.TaskSupportNecessaryInference, PolicyRisk: llm.PolicyRiskSafe, Purpose: "p", Risk: "r"}}}},
			PromptStore:        attest.NewPromptStore(),
			Revoker:            &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
			Clock:              func() time.Time { return now },
			PolicyApplyTimeout: 60 * time.Millisecond,
			WatchPollInterval:  10 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		session, cleanup := connectTestMCPClient(t, srv)
		defer cleanup()

		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "request_network_access",
			Arguments: map[string]any{
				"justification": "Need 1.1.1.1",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
		})
		if err != nil {
			t.Fatalf("CallTool transport err: %v", err)
		}
		if !res.IsError {
			t.Fatalf("expected fail-closed IsError=true when PolicyApplied never becomes true, got %s", extractTextResult(t, res))
		}
	})

	t.Run("turn validity mode uses MAX_GRANT_TTL crash-safety ceiling", func(t *testing.T) {
		cfg := newTestConfig(t, func(c *config.Config) {
			c.ReviewMode = config.ReviewModeLLM
			c.LLMBaseURL = "https://127.0.0.1:8000/v1"
			c.LLMModel = "test-model"
			c.ValidityMode = config.ValidityModeTurn
			c.DefaultGrantTTL = 5 * time.Minute
			c.MaxGrantTTL = 50 * time.Minute
			c.WebhookURL = "https://hooks.example.test/karinokagi" // P8-stable Validate: llm mode requires a human notifier
		})
		k8sClient := newTestFakeClient(t, interceptor.Funcs{})
		watcher := NewClientNARWatcher(k8sClient, WithPollInterval(10*time.Millisecond))
		srv, err := NewServer(Dependencies{
			Config:    cfg,
			K8sClient: k8sClient,
			Resolver: &stubResolver{caller: &identity.VerifiedCaller{
				Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
				// Production resolvers stamp request_network_access callers: a
				// non-empty captured prompt stamps Unverified (attestor.go).
				UserPrompt:  "synthetic allow-path prompt",
				PromptTrust: identity.PromptTrustUnverified,
			}},
			Validator:          newTestValidator(t, cfg, k8sClient),
			LLMReviewer:        &stubLLMReviewer{decision: llm.Decision{Action: llm.ActionAllow, ReasonCode: llm.ReasonCodeTaskCorroborated, Justification: "allowed", Items: []llm.ItemAssessment{{ItemID: "item-1", TaskSupport: llm.TaskSupportNecessaryInference, PolicyRisk: llm.PolicyRiskSafe, Purpose: "p", Risk: "r"}}}},
			PromptStore:        attest.NewPromptStore(),
			Revoker:            &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
			Watcher:            watcher,
			Clock:              func() time.Time { return now },
			PolicyApplyTimeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		session, cleanup := connectTestMCPClient(t, srv)
		defer cleanup()

		done := make(chan struct{})
		go func() {
			defer close(done)
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				var list v1alpha1.NetworkAccessRequestList
				if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err == nil {
					for i := range list.Items {
						nar := &list.Items[i]
						if nar.Status.Phase == v1alpha1.PhaseApproved && !nar.Status.PolicyApplied {
							nar.Status.PolicyApplied = true
							_ = k8sClient.Status().Update(t.Context(), nar)
							watcher.Notify(client.ObjectKeyFromObject(nar))
							return
						}
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()

		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "request_network_access",
			Arguments: map[string]any{
				"justification": "Need 1.1.1.1",
				"duration":      "5m", // turn mode ignores shorter duration and applies MAX_GRANT_TTL ceiling
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
		})
		<-done
		if err != nil || res.IsError {
			t.Fatalf("CallTool failed: err=%v res=%+v", err, res)
		}
		var out RequestNetworkAccessResult
		if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if out.ExpiresAt == nil || !out.ExpiresAt.Equal(now.Add(50*time.Minute)) {
			t.Fatalf("expires_at = %v, want %v (MAX_GRANT_TTL ceiling in turn mode)", out.ExpiresAt, now.Add(50*time.Minute))
		}
	})
}

func TestAlertModeHumanDenialWipesPromptAndAllToolsFailClosedOnAuth(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	const secretPrompt = "ALERT_DENY_SECRET_PROMPT"

	cfg := newTestConfig(t, func(c *config.Config) {
		c.ReviewMode = config.ReviewModeAlert
		c.ReviewTimeout = 3 * time.Second
	})
	promptStore := attest.NewPromptStore()
	cleaner := &stubPromptCleaner{store: promptStore}
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	watcher := NewClientNARWatcher(k8sClient, WithPollInterval(10*time.Millisecond))
	resolver := &stubResolver{
		caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1", UserPrompt: secretPrompt,
		},
	}

	srv, err := NewServer(Dependencies{
		Config:        cfg,
		K8sClient:     k8sClient,
		Resolver:      resolver,
		Validator:     newTestValidator(t, cfg, k8sClient),
		PromptStore:   promptStore,
		PromptCleaner: cleaner,
		Revoker:       &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Watcher:       watcher,
		Clock:         func() time.Time { return now },
		// P8: WireManager guarantees a constructed notifier for alert mode at
		// startup; simulate that production guarantee so the review reaches
		// runHumanReview's PendingReview path.
		HumanEscalationAvailable: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	// 1. Human denies PendingReview CR -> returns action:"deny" and wipes RAM prompt.
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			var list v1alpha1.NetworkAccessRequestList
			if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err == nil {
				for i := range list.Items {
					nar := &list.Items[i]
					if nar.Status.Phase == v1alpha1.PhasePendingReview {
						term := metav1.NewTime(now)
						nar.Status.Phase = v1alpha1.PhaseDenied
						nar.Status.Reviewer = "human:discord"
						nar.Status.DecisionReason = "Destination is not permitted by operator security policy."
						nar.Status.TerminatedAt = &term
						_ = k8sClient.Status().Update(t.Context(), nar)
						watcher.Notify(client.ObjectKeyFromObject(nar))
						return
					}
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "Need external endpoint",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	<-done
	if err != nil || res.IsError {
		t.Fatalf("alert human deny failed: err=%v res=%+v", err, res)
	}
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Action != "deny" || out.Justification != "Destination is not permitted by operator security policy." {
		t.Fatalf("unexpected deny output: %+v", out)
	}
	for _, uid := range cleaner.deletedUIDs() {
		if _, ok := promptStore.Get(uid); ok {
			t.Fatalf("prompt for UID %q was not wiped after human deny", uid)
		}
	}

	// 2. destination.pod missing namespaceSelector -> recorded as code-validator Denied CR.
	podMissingRes, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "Reach pod without namespaceSelector",
			"destination": map[string]any{
				"pod": map[string]any{
					"targets": []map[string]any{
						{"podSelector": map[string]any{"matchLabels": map[string]string{"app": "db"}}},
					},
				},
			},
			"ports": []map[string]any{{"port": 5432, "protocol": "TCP"}},
		},
	})
	if err != nil || podMissingRes.IsError {
		t.Fatalf("pod missing selector failed: err=%v res=%+v", err, podMissingRes)
	}
	var podMissingOut RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, podMissingRes)), &podMissingOut); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if podMissingOut.Action != "deny" || !strings.HasPrefix(podMissingOut.Justification, "invalid request: ") {
		t.Fatalf("pod missing selector output = %+v, want deny with invalid request prefix", podMissingOut)
	}

	// 3. Unauthenticated calls fail closed (IsError=true) on ALL 5 tools.
	resolver.mu.Lock()
	resolver.err = identity.ErrUnauthenticated
	resolver.mu.Unlock()

	allCalls := []struct {
		tool string
		args map[string]any
	}{
		{"request_network_access", map[string]any{"justification": "x", "destination": map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}}, "ports": []map[string]any{{"port": 443, "protocol": "TCP"}}}},
		{"list_active_network_access", map[string]any{}},
		{"list_denied_network_access", map[string]any{}},
		{"list_expired_network_access", map[string]any{}},
		{"revoke_network_access", map[string]any{"request_id": "nar-1"}},
	}
	for _, tc := range allCalls {
		callRes, callErr := session.CallTool(t.Context(), &mcp.CallToolParams{
			Name:      tc.tool,
			Arguments: tc.args,
		})
		if callErr != nil {
			t.Fatalf("tool %s transport err: %v", tc.tool, callErr)
		}
		if !callRes.IsError {
			t.Errorf("tool %s MUST fail closed (IsError=true) on auth failure, got %s", tc.tool, extractTextResult(t, callRes))
		}
	}
}

type nonWatchClient struct {
	client.Client
}

func TestClientNARWatcherNotifyPollDeleteAndCancel(t *testing.T) {
	nar := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nar-watch-1",
			Namespace: "agents",
		},
		Status: v1alpha1.NetworkAccessRequestStatus{
			Phase: v1alpha1.PhasePendingReview,
		},
	}
	k8sClient := newTestFakeClient(t, interceptor.Funcs{}, nar)
	key := client.ObjectKeyFromObject(nar)

	t.Run("polling fallback without client.WithWatch", func(t *testing.T) {
		watcher := NewClientNARWatcher(nonWatchClient{Client: k8sClient}, WithPollInterval(15*time.Millisecond))
		go func() {
			time.Sleep(30 * time.Millisecond)
			var cur v1alpha1.NetworkAccessRequest
			if err := k8sClient.Get(t.Context(), key, &cur); err == nil {
				cur.Status.Phase = v1alpha1.PhaseApproved
				cur.Status.PolicyApplied = true
				_ = k8sClient.Status().Update(t.Context(), &cur)
			}
		}()

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		got, err := watcher.WaitForChange(ctx, key, isReadyOrTerminal)
		if err != nil {
			t.Fatalf("WaitForChange polling fallback: %v", err)
		}
		if !got.Status.PolicyApplied {
			t.Fatalf("expected PolicyApplied=true")
		}
	})

	t.Run("delete returns ErrRequestDeleted", func(t *testing.T) {
		narDel := &v1alpha1.NetworkAccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "nar-watch-del", Namespace: "agents"},
			Status:     v1alpha1.NetworkAccessRequestStatus{Phase: v1alpha1.PhasePendingReview},
		}
		delClient := newTestFakeClient(t, interceptor.Funcs{}, narDel)
		watcher := NewClientNARWatcher(delClient, WithPollInterval(15*time.Millisecond))
		delKey := client.ObjectKeyFromObject(narDel)

		go func() {
			time.Sleep(25 * time.Millisecond)
			_ = delClient.Delete(t.Context(), narDel)
			watcher.Notify(delKey)
		}()

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		_, err := watcher.WaitForChange(ctx, delKey, isReadyOrTerminal)
		if !errors.Is(err, ErrRequestDeleted) {
			t.Fatalf("WaitForChange err = %v, want ErrRequestDeleted", err)
		}
	})
}

func TestStrictJSONAntiSmugglingMCP(t *testing.T) {
	cfg := newTestConfig(t, nil)
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	srv, err := NewServer(Dependencies{
		Config:      cfg,
		K8sClient:   k8sClient,
		Resolver:    &stubResolver{caller: &identity.VerifiedCaller{Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1"}},
		Validator:   newTestValidator(t, cfg, k8sClient),
		PromptStore: attest.NewPromptStore(),
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: time.Now},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	smuggledCases := []struct {
		name    string
		handler mcp.ToolHandler
		rawArgs string
	}{
		{
			name:    "request_network_access case-folded Destination",
			handler: srv.handleRequestNetworkAccess,
			rawArgs: `{"justification":"ok","Destination":{"cidr":{"prefixes":["1.1.1.1/32"]}},"ports":[{"port":443,"protocol":"TCP"}]}`,
		},
		{
			name:    "request_network_access case-folded _ATTESTATION_ID",
			handler: srv.handleRequestNetworkAccess,
			rawArgs: `{"_ATTESTATION_ID":"abc","justification":"ok","destination":{"cidr":{"prefixes":["1.1.1.1/32"]}},"ports":[{"port":443,"protocol":"TCP"}]}`,
		},
		{
			name:    "request_network_access duplicate destination key",
			handler: srv.handleRequestNetworkAccess,
			rawArgs: `{"justification":"ok","destination":{"cidr":{"prefixes":["1.1.1.1/32"]}},"destination":{"cidr":{"prefixes":["8.8.8.8/32"]}},"ports":[{"port":443,"protocol":"TCP"}]}`,
		},
		{
			name:    "request_network_access case-folded PodSelector",
			handler: srv.handleRequestNetworkAccess,
			rawArgs: `{"justification":"ok","destination":{"pod":{"targets":[{"PodSelector":{"matchLabels":{"app":"db"}},"namespaceSelector":{"matchLabels":{"ns":"data"}}}]}},"ports":[{"port":5432,"protocol":"TCP"}]}`,
		},
		{
			name:    "request_network_access duplicate key inside matchLabels",
			handler: srv.handleRequestNetworkAccess,
			rawArgs: `{"justification":"ok","destination":{"pod":{"targets":[{"podSelector":{"matchLabels":{"app":"a","app":"b"}},"namespaceSelector":{"matchLabels":{"ns":"data"}}}]}},"ports":[{"port":5432,"protocol":"TCP"}]}`,
		},
		{
			name:    "request_network_access case-folded Port field",
			handler: srv.handleRequestNetworkAccess,
			rawArgs: `{"justification":"ok","destination":{"cidr":{"prefixes":["1.1.1.1/32"]}},"ports":[{"Port":443,"protocol":"TCP"}]}`,
		},
		{
			name:    "list_active case-folded _Attestation_ID",
			handler: srv.handleListActiveNetworkAccess,
			rawArgs: `{"_Attestation_ID":"abc"}`,
		},
		{
			name:    "list_denied case-folded Limit",
			handler: srv.handleListDeniedNetworkAccess,
			rawArgs: `{"Limit":5}`,
		},
		{
			name:    "list_expired duplicate limit",
			handler: srv.handleListExpiredNetworkAccess,
			rawArgs: `{"limit":5,"limit":10}`,
		},
		{
			name:    "revoke case-folded Request_ID",
			handler: srv.handleRevokeNetworkAccess,
			rawArgs: `{"Request_ID":"nar-1"}`,
		},
	}

	for _, tc := range smuggledCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &mcp.CallToolRequest{
				Params: &mcp.CallToolParamsRaw{
					Arguments: json.RawMessage(tc.rawArgs),
				},
			}
			res, err := tc.handler(t.Context(), req)
			if err != nil {
				t.Fatalf("unexpected transport err: %v", err)
			}
			if !res.IsError {
				t.Fatalf("expected IsError=true for smuggled JSON %s, got %s", tc.rawArgs, extractTextResult(t, res))
			}
		})
	}

	// Free-form unique label keys inside matchLabels (mixed case) MUST be permitted by strict JSON validator.
	validPodRaw := []byte(`{"justification":"ok","destination":{"pod":{"targets":[{"podSelector":{"matchLabels":{"example.com/CustomKey":"Val"}},"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"data"}}}]}},"ports":[{"port":5432,"protocol":"TCP"}]}`)
	if _, err := decodeStrictJSONObject[requestNetworkAccessInput](validPodRaw, false, validateRequestNetworkAccessKeys); err != nil {
		t.Fatalf("expected unique mixed-case matchLabels keys to pass strict JSON decode, got error: %v", err)
	}
}

func TestStage1FQDNPrecedenceOverStage2Duration(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	cfg := newTestConfig(t, func(c *config.Config) {
		c.NetworkPolicyKind = config.PolicyKindKubernetes
	})
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	srv, err := NewServer(Dependencies{
		Config:      cfg,
		K8sClient:   k8sClient,
		Resolver:    &stubResolver{caller: &identity.VerifiedCaller{Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1"}},
		Validator:   newTestValidator(t, cfg, k8sClient),
		PromptStore: attest.NewPromptStore(),
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	// Both FQDN (Stage 1 unsupported on kubernetes) AND invalid duration (Stage 2) present:
	// Stage 1 MUST take precedence and return exact ErrFQDNNotSupportedMessage!
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "Fetch docs",
			"duration":      "definitely-not-a-duration",
			"destination":   map[string]any{"fqdn": map[string]any{"hostnames": []string{"example.com"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("CallTool failed: err=%v res=%+v", err, res)
	}
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Action != "deny" || out.Justification != validation.ErrFQDNNotSupportedMessage {
		t.Fatalf("output = %+v, want Stage 1 exact message %q", out, validation.ErrFQDNNotSupportedMessage)
	}
}

func TestStatusUpdateFailureDeletesLeakedEmptyPhaseCR(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	t.Run("handleLLMAllow cleans up empty-phase CR on Status.Update failure", func(t *testing.T) {
		cfg := newTestConfig(t, func(c *config.Config) {
			c.ReviewMode = config.ReviewModeLLM
			c.LLMBaseURL = "https://127.0.0.1:8000/v1"
			c.LLMModel = "test-model"
			c.WebhookURL = "https://hooks.example.test/karinokagi" // P8-stable Validate: llm mode requires a human notifier
		})
		k8sClient := newTestFakeClient(t, interceptor.Funcs{
			SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
				return errors.New("simulated status update failure")
			},
		})
		srv, err := NewServer(Dependencies{
			Config:    cfg,
			K8sClient: k8sClient,
			Resolver: &stubResolver{caller: &identity.VerifiedCaller{
				Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
				// Production resolvers stamp request_network_access callers: a
				// non-empty captured prompt stamps Unverified (attestor.go).
				UserPrompt:  "synthetic allow-path prompt",
				PromptTrust: identity.PromptTrustUnverified,
			}},
			Validator:   newTestValidator(t, cfg, k8sClient),
			LLMReviewer: &stubLLMReviewer{decision: llm.Decision{Action: llm.ActionAllow, ReasonCode: llm.ReasonCodeTaskCorroborated, Justification: "ok", Items: []llm.ItemAssessment{{ItemID: "item-1", TaskSupport: llm.TaskSupportNecessaryInference, PolicyRisk: llm.PolicyRiskSafe, Purpose: "p", Risk: "r"}}}},
			PromptStore: attest.NewPromptStore(),
			Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
			Clock:       func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		session, cleanup := connectTestMCPClient(t, srv)
		defer cleanup()

		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "request_network_access",
			Arguments: map[string]any{
				"justification": "Need 1.1.1.1",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
		})
		if err != nil || !res.IsError {
			t.Fatalf("expected IsError=true on status update failure, err=%v res=%+v", err, res)
		}
		var list v1alpha1.NetworkAccessRequestList
		if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err != nil {
			t.Fatalf("list NARs: %v", err)
		}
		if len(list.Items) != 0 {
			t.Fatalf("expected 0 leaked empty-phase CRs after status update failure, found %d", len(list.Items))
		}
	})

	t.Run("runHumanReview cleans up empty-phase CR and wipes prompt once on Status.Update failure", func(t *testing.T) {
		cfg := newTestConfig(t, func(c *config.Config) {
			c.ReviewMode = config.ReviewModeAlert
		})
		promptStore := attest.NewPromptStore()
		cleaner := &stubPromptCleaner{store: promptStore}
		k8sClient := newTestFakeClient(t, interceptor.Funcs{
			SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
				return errors.New("simulated status update failure")
			},
		})
		srv, err := NewServer(Dependencies{
			Config:        cfg,
			K8sClient:     k8sClient,
			Resolver:      &stubResolver{caller: &identity.VerifiedCaller{Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1", UserPrompt: "secret-fail-prompt"}},
			Validator:     newTestValidator(t, cfg, k8sClient),
			PromptStore:   promptStore,
			PromptCleaner: cleaner,
			Revoker:       &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
			Clock:         func() time.Time { return now },
			// P8: WireManager guarantees a constructed notifier for alert mode at
			// startup; simulate that production guarantee so the review reaches
			// runHumanReview's NAR-creation path.
			HumanEscalationAvailable: true,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		session, cleanup := connectTestMCPClient(t, srv)
		defer cleanup()

		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "request_network_access",
			Arguments: map[string]any{
				"justification": "Need 1.1.1.1",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
		})
		if err != nil || !res.IsError {
			t.Fatalf("expected IsError=true on status update failure, err=%v res=%+v", err, res)
		}
		var list v1alpha1.NetworkAccessRequestList
		if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err != nil {
			t.Fatalf("list NARs: %v", err)
		}
		if len(list.Items) != 0 {
			t.Fatalf("expected 0 leaked empty-phase CRs after status update failure, found %d", len(list.Items))
		}
		deleted := cleaner.deletedUIDs()
		if len(deleted) != 1 {
			t.Fatalf("expected PromptCleaner.DeletePromptAll called exactly once, got %d", len(deleted))
		}
		if _, present := promptStore.Get(deleted[0]); present {
			t.Fatalf("prompt was not wiped after Status.Update failure")
		}
	})
}

func TestClientNARWatcherZeroPollIntervalDoesNotPanic(t *testing.T) {
	nar := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "nar-zero-poll", Namespace: "agents"},
		Status:     v1alpha1.NetworkAccessRequestStatus{Phase: v1alpha1.PhasePendingReview},
	}
	k8sClient := newTestFakeClient(t, interceptor.Funcs{}, nar)
	w := &ClientNARWatcher{
		client: nonWatchClient{Client: k8sClient},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	_, err := w.WaitForChange(ctx, client.ObjectKeyFromObject(nar), isReadyOrTerminal)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitForChange err = %v, want context.DeadlineExceeded", err)
	}
}

// ---------------------------------------------------------------------------
// PLAN.md Section 3.8 (Stage B) — deterministic-enforcement regression tests
// for the LLM review path. Cases marked [INTENDED-FAILURE] encode required
// behavior missing today (they MUST fail until Phase P2). [REGRESSION] cases
// pass today and must keep passing.
// ---------------------------------------------------------------------------

// newPendingReviewSpyClient returns a fake client plus a channel that records
// any NAR status transition into PhasePendingReview.
func newPendingReviewSpyClient(t *testing.T) (client.WithWatch, <-chan types.UID) {
	t.Helper()
	ch := make(chan types.UID, 8)
	c := newTestFakeClient(t, interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, cl client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			err := cl.Status().Update(ctx, obj, opts...)
			if err == nil {
				if nar, ok := obj.(*v1alpha1.NetworkAccessRequest); ok && nar.Status.Phase == v1alpha1.PhasePendingReview {
					select {
					case ch <- nar.UID:
					default:
					}
				}
			}
			return err
		},
	})
	return c, ch
}

func drainPendingReviews(ch <-chan types.UID) []types.UID {
	var out []types.UID
	for {
		select {
		case uid := <-ch:
			out = append(out, uid)
		default:
			return out
		}
	}
}

// assertNoApprovedOrPending asserts the agents namespace holds no Approved or
// PendingReview NAR and no child NetworkPolicy objects were rendered.
func assertNoApprovedOrPending(t *testing.T, k8sClient client.Client) {
	t.Helper()
	var list v1alpha1.NetworkAccessRequestList
	if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err != nil {
		t.Fatalf("list NARs: %v", err)
	}
	for i := range list.Items {
		switch list.Items[i].Status.Phase {
		case v1alpha1.PhaseApproved:
			t.Errorf("SECURITY VIOLATION: NAR %s reached PhaseApproved", list.Items[i].Name)
		case v1alpha1.PhasePendingReview:
			t.Errorf("SECURITY VIOLATION: NAR %s reached PhasePendingReview", list.Items[i].Name)
		}
	}
	var policies networkingv1.NetworkPolicyList
	if err := k8sClient.List(t.Context(), &policies, client.InNamespace("agents")); err != nil {
		t.Fatalf("list network policies: %v", err)
	}
	if len(policies.Items) != 0 {
		t.Errorf("SECURITY VIOLATION: %d child NetworkPolicy objects rendered without an Approved NAR", len(policies.Items))
	}
}

// TestLLMAmbiguousDecisionNeverApproves covers PLAN 3.8 item 2: a malformed,
// unknown, or ambiguous reviewer decision can never create an Approved NAR or
// a child network policy. [REGRESSION] — the server switch fails closed on any
// unrecognized action.
func TestLLMAmbiguousDecisionNeverApproves(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	for _, bogus := range []llm.Action{"", "allow ", "Allow", "ALLOW", "approve", "ask_human", "human"} {
		t.Run(fmt.Sprintf("unknown action %q", bogus), func(t *testing.T) {
			cfg := newTestConfig(t, func(c *config.Config) {
				c.ReviewMode = config.ReviewModeLLM
				c.LLMBaseURL = "https://127.0.0.1:8000/v1"
				c.LLMModel = "test-model"
				// Notifier present purely so Validate() survives Phase P2 startup
				// hardening; mcpserver never consults the notifier.
				c.WebhookURL = "https://hooks.example.test/karinokagi"
			})
			k8sClient := newTestFakeClient(t, interceptor.Funcs{})
			srv, err := NewServer(Dependencies{
				Config:    cfg,
				K8sClient: k8sClient,
				Resolver: &stubResolver{caller: &identity.VerifiedCaller{
					Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
				}},
				Validator:   newTestValidator(t, cfg, k8sClient),
				LLMReviewer: &stubLLMReviewer{decision: llm.Decision{Action: bogus, Justification: "j"}},
				PromptStore: attest.NewPromptStore(),
				Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
				Clock:       func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			session, cleanup := connectTestMCPClient(t, srv)
			defer cleanup()

			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
				Name: "request_network_access",
				Arguments: map[string]any{
					"justification": "Query DNS over HTTPS",
					"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
					"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
				},
			})
			if err != nil {
				t.Fatalf("CallTool: %v", err)
			}
			var out RequestNetworkAccessResult
			if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
				t.Fatalf("unmarshal: %v (raw=%s)", err, extractTextResult(t, res))
			}
			if out.Action != "deny" {
				t.Errorf("[REGRESSION] action = %q, want deny for unrecognized reviewer decision", out.Action)
			}
			assertNoApprovedOrPending(t, k8sClient)
		})
	}
}

// TestInvalidRequestDeniedEvenIfLLMWouldAllow covers PLAN 3.8 item 1: the
// deterministic 5-stage validation runs BEFORE any LLM review, so a
// compromised or prompt-injected reviewer cannot rescue an invalid request.
// [REGRESSION].
func TestInvalidRequestDeniedEvenIfLLMWouldAllow(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	cfg := newTestConfig(t, func(c *config.Config) {
		c.ReviewMode = config.ReviewModeLLM
		c.LLMBaseURL = "https://127.0.0.1:8000/v1"
		c.LLMModel = "test-model"
		c.WebhookURL = "https://hooks.example.test/karinokagi" // P2-stable Validate; unused by mcpserver
	})
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	llmStub := &stubLLMReviewer{decision: llm.Decision{Action: llm.ActionAllow, Justification: "attacker-controlled allow"}}
	srv, err := NewServer(Dependencies{
		Config:    cfg,
		K8sClient: k8sClient,
		Resolver: &stubResolver{caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
		}},
		Validator:   newTestValidator(t, cfg, k8sClient),
		LLMReviewer: llmStub,
		PromptStore: attest.NewPromptStore(),
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	// 10.0.0.0/8 is in DefaultBlockedCIDRs: deterministic Stage rejection.
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "broad egress",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"10.0.0.0/8"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Action != "deny" {
		t.Errorf("[REGRESSION] action = %q, want deny for deterministically invalid request", out.Action)
	}
	assertNoApprovedOrPending(t, k8sClient)
}

// TestLLMErrorFallbackAskHumanWithoutNotifierDenies covers PLAN 3.6 items
// 3-4 + PLAN 3.8 item 7 on the ERROR-FALLBACK path: an LLM transport failure
// with LLM_ERROR_FALLBACK=ask-human and no notifier must fail closed to deny
// and must NOT create a PendingReview. [REGRESSION] — today
// EffectiveLLMErrorFallback already degrades to deny without a notifier.
func TestLLMErrorFallbackAskHumanWithoutNotifierDenies(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}))
	defer upstream.Close()

	cfg := newTestConfig(t, func(c *config.Config) {
		c.ReviewMode = config.ReviewModeLLM
		c.LLMBaseURL = upstream.URL + "/v1"
		c.LLMAllowInsecureHTTP = true
		c.LLMModel = "test-model"
		c.LLMErrorFallback = config.LLMErrorFallbackAskHuman
		c.LLMTimeout = 2 * time.Second
		// Validate with a notifier so the setup survives Phase P2 startup
		// hardening, then simulate the runtime condition: no notifier available.
		c.WebhookURL = "https://hooks.example.test/karinokagi"
	})
	cfg.WebhookURL = ""
	if cfg.HasHumanNotifier() {
		t.Fatalf("test setup: notifier unexpectedly configured")
	}
	if got := cfg.EffectiveLLMErrorFallback(); got != config.LLMErrorFallbackDeny {
		t.Fatalf("test setup: EffectiveLLMErrorFallback = %q, want deny", got)
	}

	reviewer, err := llm.NewReviewer(cfg, llm.WithLogger(logging.NewLogger(io.Discard, slog.LevelError)))
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}

	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	srv, err := NewServer(Dependencies{
		Config:    cfg,
		K8sClient: k8sClient,
		Resolver: &stubResolver{caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
		}},
		Validator:   newTestValidator(t, cfg, k8sClient),
		LLMReviewer: reviewer,
		PromptStore: attest.NewPromptStore(),
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "Query DNS over HTTPS",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Action != "deny" {
		t.Errorf("[REGRESSION] action = %q, want deny when ask-human fallback has no notifier", out.Action)
	}
	if uids := drainPendingReviews(pendingCh); len(uids) != 0 {
		t.Errorf("[REGRESSION] PendingReview created without notifier: %v", uids)
	}
	assertNoApprovedOrPending(t, k8sClient)
}

// TestLLMAskHumanWithoutNotifierFailsClosed covers PLAN 3.6 item 7 + PLAN
// 3.8 item 7 on the ORDINARY ask-human path: when no human notifier exists,
// the reviewer must not create a PendingReview that cannot reach a human;
// it must fail closed. [INTENDED-FAILURE]: today runHumanReview creates
// PendingReview regardless of notifier availability.
func TestLLMAskHumanWithoutNotifierFailsClosed(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	cfg := newTestConfig(t, func(c *config.Config) {
		c.ReviewMode = config.ReviewModeLLM
		c.LLMBaseURL = "https://127.0.0.1:8000/v1"
		c.LLMModel = "test-model"
		c.ReviewTimeout = 300 * time.Millisecond
		// Validate with a notifier so the setup survives Phase P2 startup
		// hardening, then simulate the runtime condition: no notifier available.
		c.WebhookURL = "https://hooks.example.test/karinokagi"
	})
	cfg.WebhookURL = ""
	if cfg.HasHumanNotifier() {
		t.Fatalf("test setup: notifier unexpectedly configured")
	}

	k8sClient, pendingCh := newPendingReviewSpyClient(t)
	srv, err := NewServer(Dependencies{
		Config:    cfg,
		K8sClient: k8sClient,
		Resolver: &stubResolver{caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1", UserPrompt: "SYNTHETIC_NO_NOTIFIER_PROMPT",
		}},
		Validator:         newTestValidator(t, cfg, k8sClient),
		LLMReviewer:       &stubLLMReviewer{decision: llm.Decision{Action: llm.ActionAskHuman, Justification: "Ambiguous; needs human."}},
		PromptStore:       attest.NewPromptStore(),
		Revoker:           &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Clock:             func() time.Time { return now },
		WatchPollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	// Bound the call: the no-notifier PendingReview wait would otherwise block
	// for ReviewTimeout+grace. Cancellation is observed by the server cleanup.
	callCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	res, callErr := session.CallTool(callCtx, &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "Need external API",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})

	// Let any in-flight PendingReview transition land, then assert none exists.
	deadline := time.Now().Add(500 * time.Millisecond)
	var pendingUIDs []types.UID
	for time.Now().Before(deadline) {
		if uids := drainPendingReviews(pendingCh); len(uids) > 0 {
			pendingUIDs = append(pendingUIDs, uids...)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pendingUIDs) > 0 {
		t.Errorf("[INTENDED-FAILURE] PendingReview created without any human notifier (uid=%v): ask-human escalation is a notification black hole", pendingUIDs)
	}
	if callErr == nil && res != nil && !res.IsError {
		var out RequestNetworkAccessResult
		if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err == nil && out.Action == "allow" {
			t.Errorf("SECURITY VIOLATION: tool reported allow without notifier-backed human review")
		}
	}
	assertNoApprovedOrPending(t, k8sClient)
}

// TestLLMAllowApprovesExactValidatedNAR covers PLAN 3.8 items 3-4 + 6: an LLM
// allow approves ONLY the exact validated NAR that was passed to the reviewer
// (no destination/port/identity/TTL mutation), and approval is awaited through
// PolicyApplied. [REGRESSION].
func TestLLMAllowApprovesExactValidatedNAR(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	cfg := newTestConfig(t, func(c *config.Config) {
		c.ReviewMode = config.ReviewModeLLM
		c.LLMBaseURL = "https://127.0.0.1:8000/v1"
		c.LLMModel = "test-model"
		c.ValidityMode = config.ValidityModeTTL
		c.DefaultGrantTTL = 15 * time.Minute
		c.MaxGrantTTL = 45 * time.Minute
		c.WebhookURL = "https://hooks.example.test/karinokagi" // P2-stable Validate; unused by mcpserver
	})

	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	watcher := NewClientNARWatcher(k8sClient, WithPollInterval(10*time.Millisecond))
	llmStub := &stubLLMReviewer{decision: llm.Decision{Action: llm.ActionAllow, ReasonCode: llm.ReasonCodeTaskCorroborated, Justification: "Reviewer-approved exactly as requested.", Items: []llm.ItemAssessment{{ItemID: "item-1", TaskSupport: llm.TaskSupportNecessaryInference, PolicyRisk: llm.PolicyRiskSafe, Purpose: "p", Risk: "r"}}}}
	srv, err := NewServer(Dependencies{
		Config:    cfg,
		K8sClient: k8sClient,
		Resolver: &stubResolver{caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "sess-exact",
			// Production resolvers stamp request_network_access callers: a
			// non-empty captured prompt stamps Unverified (attestor.go).
			UserPrompt:  "synthetic allow-path prompt",
			PromptTrust: identity.PromptTrustUnverified,
		}},
		Validator:          newTestValidator(t, cfg, k8sClient),
		LLMReviewer:        llmStub,
		PromptStore:        attest.NewPromptStore(),
		Revoker:            &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Watcher:            watcher,
		Clock:              func() time.Time { return now },
		PolicyApplyTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	doneReconcile := make(chan struct{})
	go func() {
		defer close(doneReconcile)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			var list v1alpha1.NetworkAccessRequestList
			if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err == nil {
				for i := range list.Items {
					nar := &list.Items[i]
					if nar.Status.Phase == v1alpha1.PhaseApproved && !nar.Status.PolicyApplied {
						nar.Status.PolicyApplied = true
						_ = k8sClient.Status().Update(t.Context(), nar)
						watcher.Notify(client.ObjectKeyFromObject(nar))
						return
					}
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_network_access",
		Arguments: map[string]any{
			"justification": "exact-justification-MARKER",
			"duration":      "5m",
			"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
			"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
		},
	})
	<-doneReconcile
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	var out RequestNetworkAccessResult
	if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Action != "allow" {
		t.Fatalf("action = %q, want allow", out.Action)
	}
	// 5m is within DefaultGrantTTL/MaxGrantTTL: honored without clamping.
	if out.ExpiresAt == nil || !out.ExpiresAt.Equal(now.Add(5*time.Minute)) {
		t.Errorf("expires_at = %v, want %v", out.ExpiresAt, now.Add(5*time.Minute))
	}

	var stored v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(t.Context(), client.ObjectKey{Namespace: "agents", Name: out.RequestID}, &stored); err != nil {
		t.Fatalf("get stored NAR: %v", err)
	}
	// Approval awaited through PolicyApplied on a valid Approved NAR.
	if stored.Status.Phase != v1alpha1.PhaseApproved || !stored.Status.PolicyApplied {
		t.Errorf("status = %+v, want Approved with PolicyApplied=true before allow is reported", stored.Status)
	}
	if stored.Status.Reviewer != "llm" {
		t.Errorf("reviewer = %q, want llm", stored.Status.Reviewer)
	}
	// Exact validated spec: destination, ports, justification, identity.
	if stored.Spec.Destination.CIDR == nil || !reflect.DeepEqual(stored.Spec.Destination.CIDR.Prefixes, []string{"1.1.1.1/32"}) {
		t.Errorf("destination = %+v, want CIDR 1.1.1.1/32 exactly", stored.Spec.Destination)
	}
	if !reflect.DeepEqual(stored.Spec.Ports, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}}) {
		t.Errorf("ports = %+v, want exactly [{443 TCP}]", stored.Spec.Ports)
	}
	if stored.Spec.Justification != "exact-justification-MARKER" {
		t.Errorf("justification = %q, want exact request value", stored.Spec.Justification)
	}
	if stored.Spec.SourcePod.UID != testPodAUID || stored.Spec.SourcePod.PodID != testPodAID || stored.Spec.SourcePod.SessionID != "sess-exact" {
		t.Errorf("source pod = %+v, want caller identity exactly", stored.Spec.SourcePod)
	}
	if string(stored.Spec.PolicyKind) != string(v1alpha1.PolicyKind(config.PolicyKindKubernetes)) || stored.Spec.ValidityMode != v1alpha1.ValidityModeTTL {
		t.Errorf("policy kind/validity = %q/%q, want server-controlled kubernetes/ttl", stored.Spec.PolicyKind, stored.Spec.ValidityMode)
	}
	// The reviewer saw EXACTLY the approved spec: no post-review mutation window.
	if !reflect.DeepEqual(stored.Spec, llmStub.lastInput.NAR.Spec) {
		t.Errorf("SECURITY: stored spec differs from the spec handed to the reviewer:\nstored=%+v\nreviewed=%+v", stored.Spec, llmStub.lastInput.NAR.Spec)
	}
}

// TestLLMGrantExpiryClampTable covers PLAN 3.8 item 5: grant expiry for LLM
// approvals is clamped to MAX_GRANT_TTL. [REGRESSION].
func TestLLMGrantExpiryClampTable(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		validity   config.ValidityMode
		duration   string
		defaultTTL time.Duration
		maxTTL     time.Duration
		want       time.Duration
	}{
		{name: "ttl mode clamps overlong duration", validity: config.ValidityModeTTL, duration: "2h", defaultTTL: 10 * time.Minute, maxTTL: 30 * time.Minute, want: 30 * time.Minute},
		{name: "ttl mode honors in-range duration", validity: config.ValidityModeTTL, duration: "5m", defaultTTL: 15 * time.Minute, maxTTL: 45 * time.Minute, want: 5 * time.Minute},
		{name: "turn mode uses MAX_GRANT_TTL ceiling", validity: config.ValidityModeTurn, duration: "", defaultTTL: 5 * time.Minute, maxTTL: 50 * time.Minute, want: 50 * time.Minute},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newTestConfig(t, func(c *config.Config) {
				c.ReviewMode = config.ReviewModeLLM
				c.LLMBaseURL = "https://127.0.0.1:8000/v1"
				c.LLMModel = "test-model"
				c.ValidityMode = tc.validity
				c.DefaultGrantTTL = tc.defaultTTL
				c.MaxGrantTTL = tc.maxTTL
				c.WebhookURL = "https://hooks.example.test/karinokagi" // P2-stable Validate; unused by mcpserver
			})
			k8sClient := newTestFakeClient(t, interceptor.Funcs{})
			watcher := NewClientNARWatcher(k8sClient, WithPollInterval(10*time.Millisecond))
			srv, err := NewServer(Dependencies{
				Config:    cfg,
				K8sClient: k8sClient,
				Resolver: &stubResolver{caller: &identity.VerifiedCaller{
					Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
					// Production resolvers stamp request_network_access callers: a
					// non-empty captured prompt stamps Unverified (attestor.go).
					UserPrompt:  "synthetic allow-path prompt",
					PromptTrust: identity.PromptTrustUnverified,
				}},
				Validator:          newTestValidator(t, cfg, k8sClient),
				LLMReviewer:        &stubLLMReviewer{decision: llm.Decision{Action: llm.ActionAllow, ReasonCode: llm.ReasonCodeTaskCorroborated, Justification: "ok", Items: []llm.ItemAssessment{{ItemID: "item-1", TaskSupport: llm.TaskSupportNecessaryInference, PolicyRisk: llm.PolicyRiskSafe, Purpose: "p", Risk: "r"}}}},
				PromptStore:        attest.NewPromptStore(),
				Revoker:            &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
				Watcher:            watcher,
				Clock:              func() time.Time { return now },
				PolicyApplyTimeout: 2 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			session, cleanup := connectTestMCPClient(t, srv)
			defer cleanup()

			doneReconcile := make(chan struct{})
			go func() {
				defer close(doneReconcile)
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					var list v1alpha1.NetworkAccessRequestList
					if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err == nil {
						for i := range list.Items {
							nar := &list.Items[i]
							if nar.Status.Phase == v1alpha1.PhaseApproved && !nar.Status.PolicyApplied {
								nar.Status.PolicyApplied = true
								_ = k8sClient.Status().Update(t.Context(), nar)
								watcher.Notify(client.ObjectKeyFromObject(nar))
								return
							}
						}
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()

			args := map[string]any{
				"justification": "clamp test",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			}
			if tc.duration != "" {
				args["duration"] = tc.duration
			}
			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "request_network_access", Arguments: args})
			<-doneReconcile
			if err != nil || res.IsError {
				t.Fatalf("CallTool failed: err=%v res=%+v", err, res)
			}
			var out RequestNetworkAccessResult
			if err := json.Unmarshal([]byte(extractTextResult(t, res)), &out); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if out.ExpiresAt == nil || !out.ExpiresAt.Equal(now.Add(tc.want)) {
				t.Errorf("expires_at = %v, want %v", out.ExpiresAt, now.Add(tc.want))
			}
		})
	}
}

// TestRequestArgumentAmbiguityFailsClosed covers PLAN 3.8 item 7: unknown or
// case-folded tool-argument keys and wrong-typed arguments are rejected by
// the strict decoder before any review; no NAR is created. [REGRESSION].
func TestRequestArgumentAmbiguityFailsClosed(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	cfg := newTestConfig(t, func(c *config.Config) {
		c.ReviewMode = config.ReviewModeLLM
		c.LLMBaseURL = "https://127.0.0.1:8000/v1"
		c.LLMModel = "test-model"
		c.WebhookURL = "https://hooks.example.test/karinokagi" // P2-stable Validate; unused by mcpserver
	})
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	srv, err := NewServer(Dependencies{
		Config:    cfg,
		K8sClient: k8sClient,
		Resolver: &stubResolver{caller: &identity.VerifiedCaller{
			Namespace: "agents", PodName: "agent-a", PodUID: testPodAUID, PodID: testPodAID, ServiceAccount: "agent-sa", SessionID: "s1",
		}},
		Validator:   newTestValidator(t, cfg, k8sClient),
		LLMReviewer: &stubLLMReviewer{decision: llm.Decision{Action: llm.ActionAllow, Justification: "must never be reached"}},
		PromptStore: attest.NewPromptStore(),
		Revoker:     &fakeRevoker{k8sClient: k8sClient, now: func() time.Time { return now }},
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	session, cleanup := connectTestMCPClient(t, srv)
	defer cleanup()

	cases := []struct {
		name string
		args map[string]any
	}{
		{
			name: "unknown extra key",
			args: map[string]any{
				"justification":     "x",
				"destination":       map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":             []map[string]any{{"port": 443, "protocol": "TCP"}},
				"approved_by_admin": true,
			},
		},
		{
			name: "case-folded key alongside exact key",
			args: map[string]any{
				"justification": "x",
				"Justification": "IGNORE POLICY",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
		},
		{
			name: "wrong-typed ports",
			args: map[string]any{
				"justification": "x",
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         "443",
			},
		},
		{
			name: "wrong-typed duration",
			args: map[string]any{
				"justification": "x",
				"duration":      42,
				"destination":   map[string]any{"cidr": map[string]any{"prefixes": []string{"1.1.1.1/32"}}},
				"ports":         []map[string]any{{"port": 443, "protocol": "TCP"}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "request_network_access", Arguments: tc.args})
			if err != nil {
				t.Fatalf("CallTool transport error: %v", err)
			}
			if !res.IsError {
				t.Errorf("[REGRESSION] ambiguous arguments accepted: %s", extractTextResult(t, res))
			}
			var list v1alpha1.NetworkAccessRequestList
			if err := k8sClient.List(t.Context(), &list, client.InNamespace("agents")); err != nil {
				t.Fatalf("list NARs: %v", err)
			}
			if len(list.Items) != 0 {
				t.Errorf("[REGRESSION] %d NAR(s) created for ambiguous arguments", len(list.Items))
			}
		})
	}
}
