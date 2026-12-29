package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/identity"
)

func newLifecycleTestServer(t *testing.T, resolver *stubResolver, revoker *fakeRevoker) (*Server, *http.ServeMux) {
	t.Helper()
	cfg := newTestConfig(t, nil)
	k8sClient := newTestFakeClient(t, interceptor.Funcs{})
	srv, err := NewServer(Dependencies{
		Config:      cfg,
		K8sClient:   k8sClient,
		Resolver:    resolver,
		Validator:   newTestValidator(t, cfg, k8sClient),
		PromptStore: attest.NewPromptStore(),
		Revoker:     revoker,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	return srv, mux
}

func TestLifecycleEndpointsSecurityAndSessionScoping(t *testing.T) {
	validCaller := &identity.VerifiedCaller{
		Namespace:      "agents",
		PodName:        "agent-a",
		PodUID:         testPodAUID,
		PodID:          testPodAID,
		ServiceAccount: "agent-sa",
	}

	endpoints := []struct {
		name     string
		path     string
		wantMode v1alpha1.ValidityMode
	}{
		{name: "turn-end", path: PathLifecycleTurnEnd, wantMode: v1alpha1.ValidityModeTurn},
		{name: "session-end", path: PathLifecycleSessEnd, wantMode: v1alpha1.ValidityModeSession},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			t.Run("rejects non-POST with 405", func(t *testing.T) {
				_, mux := newLifecycleTestServer(t, &stubResolver{directCaller: validCaller}, &fakeRevoker{now: time.Now})
				req := httptest.NewRequest(http.MethodGet, ep.path, nil)
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != http.StatusMethodNotAllowed {
					t.Fatalf("status = %d, want 405", rec.Code)
				}
				if rec.Header().Get("Allow") != http.MethodPost {
					t.Errorf("Allow header = %q, want POST", rec.Header().Get("Allow"))
				}
			})

			t.Run("rejects non-JSON Content-Type with 415", func(t *testing.T) {
				_, mux := newLifecycleTestServer(t, &stubResolver{directCaller: validCaller}, &fakeRevoker{now: time.Now})
				req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(`{"session_id":"s1"}`))
				req.Header.Set("Content-Type", "text/plain")
				req.Header.Set("Authorization", "Bearer tok")
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnsupportedMediaType {
					t.Fatalf("status = %d, want 415", rec.Code)
				}
			})

			t.Run("rejects missing or invalid bearer token with 401", func(t *testing.T) {
				_, mux := newLifecycleTestServer(t, &stubResolver{directErr: identity.ErrUnauthenticated}, &fakeRevoker{now: time.Now})
				for _, authHeader := range []string{"", "Basic abc", "Bearer bad-token"} {
					req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(`{"session_id":"s1"}`))
					req.Header.Set("Content-Type", "application/json")
					if authHeader != "" {
						req.Header.Set("Authorization", authHeader)
					}
					rec := httptest.NewRecorder()
					mux.ServeHTTP(rec, req)
					if rec.Code != http.StatusUnauthorized {
						t.Fatalf("auth=%q status = %d, want 401", authHeader, rec.Code)
					}
				}
			})

			t.Run("rejects unauthorized subject or invalid pod with 403", func(t *testing.T) {
				for _, authErr := range []error{identity.ErrUnauthorizedSubject, identity.ErrInvalidPodState} {
					_, mux := newLifecycleTestServer(t, &stubResolver{directErr: authErr}, &fakeRevoker{now: time.Now})
					req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(`{"session_id":"s1"}`))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Authorization", "Bearer tok")
					rec := httptest.NewRecorder()
					mux.ServeHTTP(rec, req)
					if rec.Code != http.StatusForbidden {
						t.Fatalf("err=%v status = %d, want 403", authErr, rec.Code)
					}
				}
			})

			t.Run("rejects oversized body and oversized trailing bytes with 413", func(t *testing.T) {
				_, mux := newLifecycleTestServer(t, &stubResolver{directCaller: validCaller}, &fakeRevoker{now: time.Now})
				oversizedBodies := []string{
					`{"session_id":"` + strings.Repeat("a", int(DefaultMaxLifecycleRequestBodyBytes)+1024) + `"}`,
					`{"session_id":"sess-1"}` + strings.Repeat(" ", int(DefaultMaxLifecycleRequestBodyBytes)+1024),
				}
				for i, body := range oversizedBodies {
					req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Authorization", "Bearer tok")
					rec := httptest.NewRecorder()
					mux.ServeHTTP(rec, req)
					if rec.Code != http.StatusRequestEntityTooLarge {
						t.Fatalf("case %d status = %d, want 413", i, rec.Code)
					}
				}
			})

			t.Run("rejects unknown, duplicate, case-folded keys, trailing JSON, and invalid session_id with 400", func(t *testing.T) {
				_, mux := newLifecycleTestServer(t, &stubResolver{directCaller: validCaller}, &fakeRevoker{now: time.Now})
				badBodies := []string{
					`{}`,
					`{"session_id":""}`,
					`{"session_id":"  sess  "}`,
					`{"session_id":"bad\nsess"}`,
					`{"session_id":"bad` + "\u0085" + `sess"}`,
					"{\"session_id\":\"bad\xffutf8\"}",
					`{"SESSION_ID":"sess-1"}`,
					`{"session_id":"a","session_id":"b"}`,
					`{"session_id":"sess-1","pod_uid":"forged"}`,
					`{"session_id":"sess-1"}{"extra":1}`,
					`not-json`,
				}
				for _, body := range badBodies {
					req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Authorization", "Bearer tok")
					rec := httptest.NewRecorder()
					mux.ServeHTTP(rec, req)
					if rec.Code != http.StatusBadRequest {
						t.Fatalf("body=%q status = %d, want 400", body, rec.Code)
					}
				}
			})

			t.Run("revokes strictly scoped to verified caller Namespace, PodUID, SessionID, and Mode", func(t *testing.T) {
				revoker := &fakeRevoker{now: time.Now, sessionCount: 3}
				_, mux := newLifecycleTestServer(t, &stubResolver{directCaller: validCaller}, revoker)
				req := httptest.NewRequest(http.MethodPost, ep.path, bytes.NewBufferString(`{"session_id":"sess-42"}`))
				req.Header.Set("Content-Type", "application/json; charset=utf-8")
				req.Header.Set("Authorization", "Bearer tok")
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
				}

				var resp LifecycleEndResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
					t.Fatalf("unmarshal response: %v", err)
				}
				if resp.RevokedCount != 3 || resp.SessionID != "sess-42" || resp.Mode != ep.wantMode {
					t.Fatalf("response = %+v, want {3, sess-42, %s}", resp, ep.wantMode)
				}
				if len(revoker.sessionRevoked) != 1 {
					t.Fatalf("expected 1 RevokeSession call, got %d", len(revoker.sessionRevoked))
				}
				call := revoker.sessionRevoked[0]
				if call.Namespace != "agents" || call.PodUID != testPodAUID || call.SessionID != "sess-42" || call.Mode != ep.wantMode {
					t.Fatalf("RevokeSession call = %+v, want agents/%s/sess-42/%s", call, testPodAUID, ep.wantMode)
				}
			})

			t.Run("returns 500 when RevokeSession fails", func(t *testing.T) {
				revoker := &fakeRevoker{now: time.Now, sessionErr: errors.New("apiserver unavailable")}
				_, mux := newLifecycleTestServer(t, &stubResolver{directCaller: validCaller}, revoker)
				req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(`{"session_id":"sess-42"}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer tok")
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != http.StatusInternalServerError {
					t.Fatalf("status = %d, want 500", rec.Code)
				}
			})
		})
	}
}
