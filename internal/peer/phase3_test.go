package peer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/peer"
)

func TestPhase3PromptResponseSerializationAndRedaction(t *testing.T) {
	t.Parallel()

	const secret = "PEER_PROMPT_SECRET_DO_NOT_LOG_88"
	resp := peer.PromptResponse{
		Prompt:      secret,
		PromptTrust: attest.PromptTrustUnverified,
	}

	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"prompt_trust":"unverified"`) {
		t.Errorf("JSON missing prompt_trust: %s", string(b))
	}

	// omitempty when legacy trust is empty.
	bEmpty, err := json.Marshal(peer.PromptResponse{Prompt: "hello"})
	if err != nil {
		t.Fatalf("marshal empty trust: %v", err)
	}
	if strings.Contains(string(bEmpty), "prompt_trust") {
		t.Errorf("expected omitempty for empty prompt_trust, got: %s", string(bEmpty))
	}

	var buf bytes.Buffer
	logger := logging.NewLogger(&buf, slog.LevelInfo)
	logger.Info("prompt resp", slog.Any("resp", resp))
	formatted := strings.Join([]string{
		buf.String(),
		resp.String(),
		fmt.Sprintf("%v", resp),
		fmt.Sprintf("%#v", resp),
	}, "\n")
	if strings.Contains(formatted, secret) {
		t.Errorf("PromptResponse leaked prompt secret:\n%s", formatted)
	}
	if !strings.Contains(buf.String(), `"prompt_trust":"unverified"`) || !strings.Contains(resp.String(), "prompt_trust=unverified") {
		t.Errorf("PromptResponse did not emit non-secret prompt_trust:\nlog=%s\nstr=%s", buf.String(), resp.String())
	}
}

func TestPhase3FetchPromptWithTrustNormalization(t *testing.T) {
	t.Parallel()

	pki := newTestPKI(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(makeFakeJWT(t, time.Now().Add(10*time.Minute).Unix())+"\n"), 0o400); err != nil {
		t.Fatalf("write token: %v", err)
	}

	cfg := testPeerConfig(pki.dir, tokenFile)
	logger := logging.NewLogger(&bytes.Buffer{}, slog.LevelError)
	reloader, err := peer.NewCertReloader(pki.dir, logger)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	// Custom TLS peer returning controlled JSON payloads.
	var wirePayload string
	rawSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(wirePayload))
	}))
	rawSrv.TLS, err = reloader.ServerTLSConfig()
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	rawSrv.StartTLS()
	defer rawSrv.Close()

	// Real server for local->peer round-trip with trust.
	promptsA := attest.NewPromptStore()
	reviewer := &fakeTokenReviewer{
		handler: func(_ context.Context, _ *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
			return &authenticationv1.TokenReview{
				Status: authenticationv1.TokenReviewStatus{
					Authenticated: true,
					Audiences:     []string{config.DefaultDomainPrefix},
					User:          authenticationv1.UserInfo{Username: "system:serviceaccount:karinokagi:karinokagi"},
				},
			}, nil
		},
	}
	authA, err := peer.NewTokenAuthenticator(cfg, reviewer)
	if err != nil {
		t.Fatalf("NewTokenAuthenticator: %v", err)
	}
	srvA, err := peer.NewServer(cfg, attest.NewMemoryStore(time.Minute), promptsA, authA, reloader, logger)
	if err != nil {
		t.Fatalf("NewServer A: %v", err)
	}
	tsA := httptest.NewUnstartedServer(srvA.Handler())
	tsA.TLS, err = reloader.ServerTLSConfig()
	if err != nil {
		t.Fatalf("ServerTLSConfig A: %v", err)
	}
	tsA.StartTLS()
	defer tsA.Close()

	promptsB := attest.NewPromptStore()
	cliB, err := peer.NewClient(cfg, staticDiscoverer{peers: []string{tsA.Listener.Addr().String()}}, reloader,
		peer.WithLocalPromptStore(promptsB),
		peer.WithLogger(logger),
	)
	if err != nil {
		t.Fatalf("NewClient B: %v", err)
	}

	// Local hit preserves trust.
	if err := promptsB.PutWithTrust("uid-local", "local prompt", attest.PromptTrustVerified, time.Minute); err != nil {
		t.Fatalf("PutWithTrust local: %v", err)
	}
	if p, tr, ok := cliB.FetchPromptWithTrust(t.Context(), "uid-local"); !ok || p != "local prompt" || tr != attest.PromptTrustVerified {
		t.Errorf("local FetchPromptWithTrust = (%q, %q, %v)", p, tr, ok)
	}

	// Peer hit preserves Unverified.
	if err := promptsA.PutWithTrust("uid-remote", "remote prompt", attest.PromptTrustUnverified, time.Minute); err != nil {
		t.Fatalf("PutWithTrust remote: %v", err)
	}
	if p, tr, ok := cliB.FetchPromptWithTrust(t.Context(), "uid-remote"); !ok || p != "remote prompt" || tr != attest.PromptTrustUnverified {
		t.Errorf("remote FetchPromptWithTrust = (%q, %q, %v)", p, tr, ok)
	}

	// Wire normalization cases via rawSrv.
	cliRaw, err := peer.NewClient(cfg, staticDiscoverer{peers: []string{rawSrv.Listener.Addr().String()}}, reloader,
		peer.WithLogger(logger),
	)
	if err != nil {
		t.Fatalf("NewClient raw: %v", err)
	}
	cases := []struct {
		name      string
		payload   string
		wantOK    bool
		wantTrust attest.PromptTrust
	}{
		{"legacy omitted prompt_trust", `{"prompt":"hello"}`, true, ""},
		{"verified preserved", `{"prompt":"hello","prompt_trust":"verified"}`, true, attest.PromptTrustVerified},
		{"unknown downgraded to unverified", `{"prompt":"hello","prompt_trust":"super-verified"}`, true, attest.PromptTrustUnverified},
		{"missing downgraded to unverified on non-empty prompt", `{"prompt":"hello","prompt_trust":"missing"}`, true, attest.PromptTrustUnverified},
		{"invisible-only rejected", `{"prompt":"\u200B \u202E","prompt_trust":"unverified"}`, false, ""},
	}
	for _, tc := range cases {
		wirePayload = tc.payload
		_, gotTrust, ok := cliRaw.FetchPromptWithTrust(t.Context(), types.UID("uid-wire"))
		if ok != tc.wantOK || gotTrust != tc.wantTrust {
			t.Errorf("%s: got (trust=%q, ok=%v), want (trust=%q, ok=%v)", tc.name, gotTrust, ok, tc.wantTrust, tc.wantOK)
		}
	}
}
