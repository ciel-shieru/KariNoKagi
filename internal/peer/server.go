package peer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
)

const (
	// PathPopAttestation is the internal peer endpoint to atomically pop an attestation.
	PathPopAttestation = "/internal/v1/peer/pop-attestation"
	// PathInspectHash is the internal peer endpoint to non-destructively inspect
	// unconsumed hash candidates for cross-replica collision detection.
	PathInspectHash = "/internal/v1/peer/inspect-hash"
	// PathPromptPrefix is the internal peer endpoint prefix for PendingReview prompts.
	PathPromptPrefix = "/internal/v1/peer/prompt/"

	maxPeerRequestBodyBytes = 64 << 10 // 64 KiB

	errCodeHashCollision    = "hash_collision"
	errCodeInputMismatch    = "input_mismatch"
	errCodeNotFound         = "not_found"
	errCodeBadRequest       = "bad_request"
	errCodeUnsupportedMedia = "unsupported_media_type"
	errCodeUnauthorized     = "unauthorized"
	errCodeForbidden        = "forbidden"
)

// PopAttestationRequest is the JSON wire payload for POST /internal/v1/peer/pop-attestation.
type PopAttestationRequest struct {
	AttestationID      string `json:"attestation_id,omitempty"`
	ToolName           string `json:"tool_name"`
	CanonicalInputHash string `json:"canonical_input_hash"`
}

// PopAttestationResponse is the JSON wire payload returned on a successful peer pop.
type PopAttestationResponse struct {
	Record attest.Record `json:"record"`
}

// InspectHashRequest is the JSON wire payload for POST /internal/v1/peer/inspect-hash.
type InspectHashRequest struct {
	ToolName           string `json:"tool_name"`
	CanonicalInputHash string `json:"canonical_input_hash"`
}

// InspectHashResponse is the JSON wire payload returned for POST /internal/v1/peer/inspect-hash.
type InspectHashResponse struct {
	Candidates []attest.HashCandidate `json:"candidates"`
}

// PromptResponse is the JSON wire payload returned for GET /internal/v1/peer/prompt/{narUID}.
type PromptResponse struct {
	Prompt      string             `json:"prompt"`
	PromptTrust attest.PromptTrust `json:"prompt_trust,omitempty"`
}

// LogValue implements slog.LogValuer and redacts Prompt while emitting non-secret PromptTrust.
func (p PromptResponse) LogValue() slog.Value {
	val := ""
	if p.Prompt != "" {
		val = logging.RedactedValue
	}
	return slog.GroupValue(
		slog.String("prompt", val),
		slog.String("prompt_trust", string(p.PromptTrust)),
	)
}

// String implements fmt.Stringer with Prompt redacted.
func (p PromptResponse) String() string {
	return fmt.Sprintf("PromptResponse{prompt=%s prompt_trust=%s}", logging.RedactedValue, p.PromptTrust)
}

// GoString implements fmt.GoStringer so %#v formatting never leaks Prompt.
func (p PromptResponse) GoString() string {
	return p.String()
}

type peerErrorResponse struct {
	Code  string `json:"code"`
	Error string `json:"error"`
}

// Server serves authenticated TLS 1.3 peer-to-peer RAM lookups on :8444.
type Server struct {
	cfg          *config.Config
	attestStore  attest.Store
	promptStore  *attest.PromptStore
	auth         *TokenAuthenticator
	certReloader *CertReloader
	logger       *slog.Logger
	handler      http.Handler
}

// NewServer constructs the :8444 internal peer HTTPS server.
func NewServer(
	cfg *config.Config,
	attestStore attest.Store,
	promptStore *attest.PromptStore,
	auth *TokenAuthenticator,
	certReloader *CertReloader,
	logger *slog.Logger,
) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	if attestStore == nil {
		return nil, errors.New("attestation store is required")
	}
	if promptStore == nil {
		return nil, errors.New("prompt store is required")
	}
	if auth == nil {
		return nil, errors.New("token authenticator is required")
	}
	if certReloader == nil {
		return nil, errors.New("cert reloader is required")
	}
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		cfg:          cfg,
		attestStore:  attestStore,
		promptStore:  promptStore,
		auth:         auth,
		certReloader: certReloader,
		logger:       logger,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST "+PathPopAttestation, s.handlePopAttestation)
	mux.HandleFunc("POST "+PathInspectHash, s.handleInspectHash)
	mux.HandleFunc("GET "+PathPromptPrefix+"{narUID}", s.handleGetPrompt)
	mux.HandleFunc("DELETE "+PathPromptPrefix+"{narUID}", s.handleDeletePrompt)
	s.handler = s.requireAuth(mux)
	return s, nil
}

// Handler returns the authenticated HTTP handler for the peer server.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// HTTPServer constructs a hardened TLS 1.3 *http.Server bound to cfg.PeerListenAddr.
func (s *Server) HTTPServer() (*http.Server, error) {
	tlsCfg, err := s.certReloader.ServerTLSConfig()
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Addr:              s.cfg.PeerListenAddr,
		Handler:           s.handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}, nil
}

// ListenAndServe runs the peer TLS server until ctx is canceled, then shuts it
// down gracefully and waits for the listener goroutine to exit.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv, err := s.HTTPServer()
	if err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.ListenAndServeTLS("", ""); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := srv.Shutdown(shutdownCtx)
		serveErr := <-errCh
		return errors.Join(shutdownErr, serveErr)
	case serveErr := <-errCh:
		return serveErr
	}
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := ExtractBearerTokenFromHeader(r.Header.Get("Authorization"))
		if err != nil {
			writePeerError(w, http.StatusUnauthorized, errCodeUnauthorized, "missing or malformed bearer token")
			return
		}
		if err := s.auth.Authenticate(r.Context(), token); err != nil {
			if errors.Is(err, ErrUnauthorizedPeer) {
				s.logger.Warn("rejected unauthorized peer service account", "path", r.URL.Path)
				writePeerError(w, http.StatusForbidden, errCodeForbidden, "forbidden peer identity")
				return
			}
			s.logger.Warn("rejected unauthenticated peer request", "path", r.URL.Path)
			writePeerError(w, http.StatusUnauthorized, errCodeUnauthorized, "authentication failed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handlePopAttestation(w http.ResponseWriter, r *http.Request) {
	if !IsJSONContentType(r.Header.Get("Content-Type")) {
		writePeerError(w, http.StatusUnsupportedMediaType, errCodeUnsupportedMedia, "Content-Type must be application/json")
		return
	}

	var req PopAttestationRequest
	if !decodeStrictPeerJSON(w, r, &req) {
		return
	}

	toolName, err := attest.NormalizeToolName(req.ToolName)
	if err != nil {
		writePeerError(w, http.StatusBadRequest, errCodeBadRequest, "invalid tool_name")
		return
	}
	if !isHexSHA256(req.CanonicalInputHash) {
		writePeerError(w, http.StatusBadRequest, errCodeBadRequest, "invalid canonical_input_hash")
		return
	}
	if req.AttestationID != "" && (len(req.AttestationID) > 128 || strings.TrimSpace(req.AttestationID) != req.AttestationID) {
		writePeerError(w, http.StatusBadRequest, errCodeBadRequest, "invalid attestation_id")
		return
	}

	var rec *attest.Record
	if req.AttestationID != "" {
		rec, err = s.attestStore.PopByID(r.Context(), req.AttestationID, toolName, req.CanonicalInputHash)
	} else {
		rec, err = s.attestStore.PopByInputHash(r.Context(), toolName, req.CanonicalInputHash)
	}
	if err != nil {
		switch {
		case errors.Is(err, attest.ErrNotFound):
			writePeerError(w, http.StatusNotFound, errCodeNotFound, "attestation not found")
		case errors.Is(err, attest.ErrHashCollision):
			writePeerError(w, http.StatusConflict, errCodeHashCollision, "cross-pod attestation hash collision")
		case errors.Is(err, attest.ErrInputMismatch):
			writePeerError(w, http.StatusConflict, errCodeInputMismatch, "attestation tool or input hash mismatch")
		default:
			writePeerError(w, http.StatusInternalServerError, "internal_error", "failed to pop attestation")
		}
		return
	}

	writePeerJSON(w, http.StatusOK, PopAttestationResponse{Record: *rec})
}

func (s *Server) handleInspectHash(w http.ResponseWriter, r *http.Request) {
	if !IsJSONContentType(r.Header.Get("Content-Type")) {
		writePeerError(w, http.StatusUnsupportedMediaType, errCodeUnsupportedMedia, "Content-Type must be application/json")
		return
	}

	var req InspectHashRequest
	if !decodeStrictPeerJSON(w, r, &req) {
		return
	}

	toolName, err := attest.NormalizeToolName(req.ToolName)
	if err != nil {
		writePeerError(w, http.StatusBadRequest, errCodeBadRequest, "invalid tool_name")
		return
	}
	if !isHexSHA256(req.CanonicalInputHash) {
		writePeerError(w, http.StatusBadRequest, errCodeBadRequest, "invalid canonical_input_hash")
		return
	}

	inspector, ok := s.attestStore.(attest.HashInspector)
	if !ok {
		writePeerError(w, http.StatusNotImplemented, "not_implemented", "attestation store does not support non-destructive hash inspection")
		return
	}
	candidates, err := inspector.InspectByInputHash(r.Context(), toolName, req.CanonicalInputHash)
	if err != nil {
		writePeerError(w, http.StatusInternalServerError, "internal_error", "failed to inspect hash candidates")
		return
	}
	if candidates == nil {
		candidates = []attest.HashCandidate{}
	}
	writePeerJSON(w, http.StatusOK, InspectHashResponse{Candidates: candidates})
}

func (s *Server) handleGetPrompt(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("narUID")
	if !isValidNARUID(uid) {
		writePeerError(w, http.StatusBadRequest, errCodeBadRequest, "invalid narUID")
		return
	}
	prompt, trust, ok := s.promptStore.GetWithTrust(types.UID(uid))
	if !ok {
		writePeerError(w, http.StatusNotFound, errCodeNotFound, "prompt not found")
		return
	}
	writePeerJSON(w, http.StatusOK, PromptResponse{Prompt: prompt, PromptTrust: trust})
}

func (s *Server) handleDeletePrompt(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("narUID")
	if !isValidNARUID(uid) {
		writePeerError(w, http.StatusBadRequest, errCodeBadRequest, "invalid narUID")
		return
	}
	s.promptStore.Delete(types.UID(uid))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func decodeStrictPeerJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxPeerRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writePeerError(w, http.StatusRequestEntityTooLarge, errCodeBadRequest, "request body too large")
			return false
		}
		writePeerError(w, http.StatusBadRequest, errCodeBadRequest, "invalid JSON payload")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writePeerError(w, http.StatusBadRequest, errCodeBadRequest, "unexpected trailing JSON data")
		return false
	}
	return true
}

// IsJSONContentType reports whether header has media type "application/json".
func IsJSONContentType(header string) bool {
	if strings.TrimSpace(header) == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(header)
	return err == nil && strings.EqualFold(mt, "application/json")
}

func writePeerError(w http.ResponseWriter, status int, code, msg string) {
	writePeerJSON(w, status, peerErrorResponse{Code: code, Error: msg})
}

func writePeerJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isValidNARUID(uid string) bool {
	if uid == "" || len(uid) > 128 || strings.TrimSpace(uid) != uid {
		return false
	}
	for i := range len(uid) {
		c := uid[i]
		if c < 0x21 || c > 0x7e || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

// PeerServerName returns the default DNS SAN ServerName verified on peer TLS
// connections when dialing sibling pod IPs directly.
func PeerServerName(cfg *config.Config) string {
	if cfg == nil || cfg.PeerHeadlessService == "" || cfg.PodNamespace == "" {
		return ""
	}
	return fmt.Sprintf("%s.%s.svc", cfg.PeerHeadlessService, cfg.PodNamespace)
}
