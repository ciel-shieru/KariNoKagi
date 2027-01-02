package human_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/review/human"
)

type trustMemPromptProvider struct {
	*memPromptProvider
	trusts map[types.UID]attest.PromptTrust
}

func (t *trustMemPromptProvider) FetchPromptWithTrust(_ context.Context, narUID types.UID) (string, attest.PromptTrust, bool) {
	p, ok := t.FetchPrompt(context.Background(), narUID)
	return p, t.trusts[narUID], ok
}

func TestPhase3ReviewCardHonestProvenanceHeadings(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name        string
		legacy      bool
		prompt      string
		hasPrompt   bool
		trust       attest.PromptTrust
		wantHeading string
		wantPrompt  string
	}{
		{
			name:        "unverified via PromptTrustProvider",
			prompt:      "fetch example.com",
			hasPrompt:   true,
			trust:       attest.PromptTrustUnverified,
			wantHeading: "Captured User Prompt (Unverified — In-Pod Hook)",
			wantPrompt:  "fetch example.com",
		},
		{
			name:        "verified via PromptTrustProvider",
			prompt:      "witnessed prompt",
			hasPrompt:   true,
			trust:       attest.PromptTrustVerified,
			wantHeading: "Captured User Prompt (Verified)",
			wantPrompt:  "witnessed prompt",
		},
		{
			name:        "empty trust via PromptTrustProvider renders unverified",
			prompt:      "legacy peer prompt",
			hasPrompt:   true,
			trust:       "",
			wantHeading: "Captured User Prompt (Unverified — In-Pod Hook)",
			wantPrompt:  "legacy peer prompt",
		},
		{
			name:        "unknown trust via PromptTrustProvider renders unverified",
			prompt:      "unknown trust prompt",
			hasPrompt:   true,
			trust:       attest.PromptTrust("bogus"),
			wantHeading: "Captured User Prompt (Unverified — In-Pod Hook)",
			wantPrompt:  "unknown trust prompt",
		},
		{
			name:        "legacy PromptProvider without FetchPromptWithTrust renders unverified",
			legacy:      true,
			prompt:      "legacy provider prompt",
			hasPrompt:   true,
			wantHeading: "Captured User Prompt (Unverified — In-Pod Hook)",
			wantPrompt:  "legacy provider prompt",
		},
		{
			name:        "missing prompt renders not available",
			hasPrompt:   false,
			wantHeading: "Captured User Prompt (Not Available)",
			wantPrompt:  "(not available)",
		},
		{
			name:        "invisible-only prompt renders not available",
			prompt:      "\u200B \u202E",
			hasPrompt:   true,
			trust:       attest.PromptTrustUnverified,
			wantHeading: "Captured User Prompt (Not Available)",
			wantPrompt:  "(not available)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rawToken, hash, err := human.GenerateCallbackToken()
			if err != nil {
				t.Fatalf("GenerateCallbackToken: %v", err)
			}
			nar := newPendingNAR("nar-p3", "agents", "uid-p3", now.Add(-10*time.Second), hash)
			k8sClient := newFakeClient(t, nar)

			base := newMemPromptProvider()
			if tc.hasPrompt {
				base.Set("uid-p3", tc.prompt)
			}
			var provider human.PromptProvider = base
			if !tc.legacy {
				provider = &trustMemPromptProvider{
					memPromptProvider: base,
					trusts:            map[types.UID]attest.PromptTrust{"uid-p3": tc.trust},
				}
			}

			cfg := config.DefaultConfig()
			cfg.ReviewTimeout = 5 * time.Minute
			coord, err := human.NewCoordinator(cfg, k8sClient, provider, human.WithClock(func() time.Time { return now }))
			if err != nil {
				t.Fatalf("NewCoordinator: %v", err)
			}

			mux := http.NewServeMux()
			coord.RegisterRoutes(mux)

			req := httptest.NewRequest(http.MethodGet, "/review/agents/nar-p3?token="+url.QueryEscape(rawToken), nil)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			body := rec.Body.String()
			if strings.Contains(body, "Verified User Prompt") {
				t.Errorf("SECURITY VIOLATION: card rendered misleading 'Verified User Prompt' heading")
			}
			if !strings.Contains(body, "<h2>"+tc.wantHeading+"</h2>") {
				t.Errorf("missing heading %q in body:\n%s", tc.wantHeading, body)
			}
			if !strings.Contains(body, tc.wantPrompt) {
				t.Errorf("missing prompt display %q in body:\n%s", tc.wantPrompt, body)
			}
		})
	}
}
