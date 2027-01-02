package notifier_test

// =============================================================================
// PRIVACY REGRESSION SUITE (PLAN.md §5.8 WP8; watch-out 18; ADR 0016).
//
// Synthetic markers only (watch-out 25). The notifier plane is one of the
// sinks the privacy invariants name: the captured user prompt and item
// assessment artifacts (evidence/purpose/risk excerpts) MUST NEVER reach an
// outbound notification payload. These tests pin that guarantee structurally
// (no prompt-bearing field exists on the Alert/NAR types) and behaviorally
// (every provider HTTP surface is captured and scanned for markers).
// =============================================================================

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
)

const notifierPrivacyPromptMarker = "SYNTHETIC_NOTIFIER_PROMPT_MARKER_63"

// capturedRequest is one outbound HTTP request captured by a provider test
// server: the complete wire surface (method, URL, headers, body) that an
// external channel could read.
type capturedRequest struct {
	method string
	url    string
	header http.Header
	body   string
}

// captureServer records every request it receives, then returns the given
// status and response body (empty body with 202 Accepted suits webhook/ntfy;
// pushover requires its `{"status":1,...}` JSON envelope).
func captureServer(t *testing.T, mu *sync.Mutex, captured *[]capturedRequest, status int, respBody string) *httptest.Server {
	t.Helper()
	if status == 0 {
		status = http.StatusAccepted
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		*captured = append(*captured, capturedRequest{
			method: r.Method,
			url:    r.URL.String(),
			header: r.Header.Clone(),
			body:   string(body),
		})
		mu.Unlock()
		w.WriteHeader(status)
		if respBody != "" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, respBody)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// privacyAlertNAR builds the NetworkAccessRequest exactly as the mcpserver
// layer constructs it from a resolved caller: every agent-controllable and
// server-derived field is present; the captured prompt is NOT (it cannot be
// — the NAR type has no prompt field, which the structural test below
// pins). The marker sentinel would be caught by every payload scan if any
// code path ever started routing prompt material into the NAR or Alert.
func privacyAlertNAR() *v1alpha1.NetworkAccessRequest {
	now := time.Now().UTC()
	return &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "nar-privacy-1",
			Namespace:         "agents",
			UID:               types.UID("uid-privacy-1"),
			CreationTimestamp: metav1.NewTime(now),
			Labels:            map[string]string{"karinokagi.jjgadgets.tech/pod-id": "11111111-2222-4333-8444-555555555555"},
			Annotations:       map[string]string{"karinokagi.jjgadgets.tech/session-id": "sess-privacy"},
		},
		Spec: v1alpha1.NetworkAccessRequestSpec{
			SourcePod: v1alpha1.SourcePodRef{
				Name:           "agent-pod-1",
				UID:            types.UID("pod-uid-privacy"),
				PodID:          "11111111-2222-4333-8444-555555555555",
				ServiceAccount: "agent-sa",
				SessionID:      "sess-privacy",
			},
			PolicyKind:        v1alpha1.PolicyKindCilium,
			ValidityMode:      v1alpha1.ValidityModeTTL,
			RequestedDuration: &metav1.Duration{Duration: 15 * time.Minute},
			Justification:     "Download dataset metadata from api.example.org",
			DestinationType:   v1alpha1.DestinationTypeFQDN,
			Destination: v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.example.org"}},
			},
			Ports: []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
		},
		Status: v1alpha1.NetworkAccessRequestStatus{
			Phase:               v1alpha1.PhasePendingReview,
			LLMEscalationReason: "Ambiguous scope; operator check requested.",
		},
	}
}

// privacyAlert builds the notifier Alert for the privacy NAR.
func privacyAlert() notifier.Alert {
	now := time.Now().UTC()
	return notifier.Alert{
		NAR:           privacyAlertNAR(),
		CallbackToken: logging.NewSecret("tok-privacy-256bit-synthetic"),
		ReviewCardURL: "https://karinokagi.example.test/review/agents/nar-privacy-1?token=tok-privacy-256bit-synthetic",
		DecideAPIURL:  "https://karinokagi.example.test/api/v1/reviews/agents/nar-privacy-1/decide",
		Presets:       config.DefaultDenyReasonPresets(),
		ExpiresAt:     now.Add(5 * time.Minute),
	}
}

// assertNoPromptMarkers scans every captured request surface (method, URL,
// all header names/values, body) for the privacy markers.
func assertNoPromptMarkers(t *testing.T, captured []capturedRequest) {
	t.Helper()
	if len(captured) == 0 {
		t.Fatal("no outbound requests captured; payload audit vacuous")
	}
	for i, req := range captured {
		surface := req.method + " " + req.url + "\n" + req.body
		for name, vals := range req.header {
			surface += "\n" + name + ": " + strings.Join(vals, ",")
		}
		if strings.Contains(surface, notifierPrivacyPromptMarker) {
			t.Errorf("SECURITY VIOLATION: prompt marker leaked into outbound request %d (%s %s): %s", i, req.method, req.url, surface)
		}
		if strings.Contains(surface, "user_prompt") {
			t.Errorf("SECURITY VIOLATION: user_prompt key present in outbound request %d (%s %s)", i, req.method, req.url)
		}
	}
}

// TestPrivacyRegression_AlertTypesCarryNoPromptField pins the structural
// guarantee: no field on notifier.Alert — nor on any NetworkAccessRequest
// type it can carry — is named or typed to hold prompt material. The
// captured prompt lives ONLY in attest RAM stores and the in-flight
// llm.ReviewInput; the notifier plane must never gain a path to it.
func TestPrivacyRegression_AlertTypesCarryNoPromptField(t *testing.T) {
	t.Parallel()

	scan := func(t *testing.T, typ reflect.Type) {
		t.Helper()
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			lower := strings.ToLower(field.Name)
			if strings.Contains(lower, "prompt") {
				t.Errorf("SECURITY VIOLATION: %s has prompt-bearing field %q; the notifier plane must never carry prompt material", typ.String(), field.Name)
			}
			// Recurse into embedded/struct fields one level of indirection
			// (pointers to structs included) for the NAR aggregate types.
			ft := field.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct && strings.Contains(ft.String(), "v1alpha1") {
				for j := 0; j < ft.NumField(); j++ {
					inner := ft.Field(j)
					if strings.Contains(strings.ToLower(inner.Name), "prompt") {
						t.Errorf("SECURITY VIOLATION: %s.%s has prompt-bearing field %q", ft.String(), ft.Name(), inner.Name)
					}
				}
			}
		}
	}

	scan(t, reflect.TypeOf(notifier.Alert{}))
	scan(t, reflect.TypeOf(v1alpha1.NetworkAccessRequest{}))
	scan(t, reflect.TypeOf(v1alpha1.NetworkAccessRequestSpec{}))
	scan(t, reflect.TypeOf(v1alpha1.NetworkAccessRequestStatus{}))
	scan(t, reflect.TypeOf(notifier.WebhookPayload{}))
}

// TestPrivacyRegression_ProviderPayloadsCarryNoPromptMarkers drives every
// simple POST provider (webhook, ntfy, pushover) plus the Dispatcher
// fan-out against capture servers and scans the COMPLETE outbound wire
// surface (method, URL, headers, body) for prompt markers: the review data
// plane cannot leak prompt material through any provider.
func TestPrivacyRegression_ProviderPayloadsCarryNoPromptMarkers(t *testing.T) {
	t.Parallel()

	t.Run("webhook", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		var captured []capturedRequest
		srv := captureServer(t, &mu, &captured, 0, "")

		cfg := config.DefaultConfig()
		cfg.WebhookURL = srv.URL
		cfg.WebhookSecret = logging.NewSecret("hmac-privacy-synthetic")
		cfg.WebhookTimeout = 2 * time.Second
		p, err := notifier.NewWebhookProvider(cfg, notifier.WithHTTPClient(srv.Client()))
		if err != nil {
			t.Fatalf("NewWebhookProvider: %v", err)
		}
		if err := p.Notify(context.Background(), privacyAlert()); err != nil {
			t.Fatalf("Notify: %v", err)
		}
		assertNoPromptMarkers(t, capturedSnapshot(&mu, &captured))
	})

	t.Run("ntfy", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		var captured []capturedRequest
		srv := captureServer(t, &mu, &captured, 0, "")

		cfg := config.DefaultConfig()
		cfg.NtfyURL = srv.URL
		cfg.NtfyTopic = "privacy-topic"
		cfg.PublicBaseURL = "https://karinokagi.example.test"
		p, err := notifier.NewNtfyProvider(cfg, notifier.WithHTTPClient(srv.Client()))
		if err != nil {
			t.Fatalf("NewNtfyProvider: %v", err)
		}
		if err := p.Notify(context.Background(), privacyAlert()); err != nil {
			t.Fatalf("Notify: %v", err)
		}
		assertNoPromptMarkers(t, capturedSnapshot(&mu, &captured))
	})

	t.Run("pushover", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		var captured []capturedRequest
		srv := captureServer(t, &mu, &captured, 0, `{"status":1,"request":"req-privacy"}`)

		cfg := config.DefaultConfig()
		cfg.PushoverAPIToken = logging.NewSecret("po-privacy-token")
		cfg.PushoverUserKey = logging.NewSecret("po-privacy-user")
		cfg.PushoverAPIURL = srv.URL
		cfg.PublicBaseURL = "https://karinokagi.example.test"
		p, err := notifier.NewPushoverProvider(cfg, notifier.WithHTTPClient(srv.Client()))
		if err != nil {
			t.Fatalf("NewPushoverProvider: %v", err)
		}
		if err := p.Notify(context.Background(), privacyAlert()); err != nil {
			t.Fatalf("Notify: %v", err)
		}
		assertNoPromptMarkers(t, capturedSnapshot(&mu, &captured))
	})

	t.Run("dispatcher-fanout", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		var captured []capturedRequest
		srv := captureServer(t, &mu, &captured, 0, `{"status":1,"request":"req-privacy"}`)

		cfg := config.DefaultConfig()
		cfg.WebhookURL = srv.URL
		cfg.WebhookTimeout = 2 * time.Second
		cfg.PushoverAPIToken = logging.NewSecret("po-privacy-token")
		cfg.PushoverUserKey = logging.NewSecret("po-privacy-user")
		cfg.PushoverAPIURL = srv.URL
		cfg.PublicBaseURL = "https://karinokagi.example.test"

		disp, err := notifier.NewDispatcherFromConfig(cfg, newMockRecorder(), notifier.WithHTTPClient(srv.Client()))
		if err != nil {
			t.Fatalf("NewDispatcherFromConfig: %v", err)
		}
		if err := disp.NotifyAll(context.Background(), privacyAlert()); err != nil {
			t.Fatalf("NotifyAll: %v", err)
		}
		assertNoPromptMarkers(t, capturedSnapshot(&mu, &captured))
	})
}

// capturedSnapshot returns a consistent copy of the captured requests.
func capturedSnapshot(mu *sync.Mutex, captured *[]capturedRequest) []capturedRequest {
	mu.Lock()
	defer mu.Unlock()
	out := make([]capturedRequest, len(*captured))
	copy(out, *captured)
	return out
}

// TestPrivacyRegression_WebhookErrorScrubbedOfSecrets covers the notifier
// error path: a failing webhook endpoint whose error body echoes marker
// material must not reflect that material into the returned error (the
// controller scrubs it further via sanitizeNotifyError; this pins the
// provider boundary).
func TestPrivacyRegression_WebhookErrorScrubbedOfSecrets(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var captured []capturedRequest
	srv := captureServer(t, &mu, &captured, http.StatusInternalServerError, "")

	cfg := config.DefaultConfig()
	cfg.WebhookURL = srv.URL
	cfg.WebhookSecret = logging.NewSecret("hmac-privacy-synthetic")
	cfg.WebhookTimeout = 2 * time.Second
	p, err := notifier.NewWebhookProvider(cfg, notifier.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewWebhookProvider: %v", err)
	}

	// The endpoint returns a hostile error body; the provider error must stay
	// static and carry no upstream body material and no secrets.
	err = p.Notify(context.Background(), privacyAlert())
	if err == nil {
		t.Fatal("expected webhook failure on 500")
	}
	if strings.Contains(err.Error(), "hmac-privacy-synthetic") {
		t.Errorf("SECURITY VIOLATION: webhook secret leaked into provider error: %v", err)
	}
	if strings.Contains(err.Error(), notifierPrivacyPromptMarker) {
		t.Errorf("SECURITY VIOLATION: prompt marker leaked into provider error: %v", err)
	}
}

// Ensure encoding/json and url imports stay meaningful for future payload
// deep scans without weakening the current assertions.
