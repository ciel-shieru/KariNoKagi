package mcpserver

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/peer"
)

// LifecycleEndResponse is the JSON payload returned by
// POST /api/v1/lifecycle/turn-end and POST /api/v1/lifecycle/session-end.
type LifecycleEndResponse struct {
	RevokedCount int                   `json:"revoked_count"`
	SessionID    string                `json:"session_id"`
	Mode         v1alpha1.ValidityMode `json:"mode"`
}

type lifecycleEndRequest struct {
	SessionID string `json:"session_id"`
}

type httpErrorResponse struct {
	Error string `json:"error"`
}

// HandleLifecycleTurnEnd handles POST /api/v1/lifecycle/turn-end, revoking all
// active turn-scoped grants belonging to (caller.Namespace, caller.PodUID, session_id).
func (s *Server) HandleLifecycleTurnEnd(w http.ResponseWriter, r *http.Request) {
	s.handleLifecycleEnd(w, r, v1alpha1.ValidityModeTurn)
}

// HandleLifecycleSessionEnd handles POST /api/v1/lifecycle/session-end, revoking
// all active session-scoped grants belonging to (caller.Namespace, caller.PodUID, session_id).
func (s *Server) HandleLifecycleSessionEnd(w http.ResponseWriter, r *http.Request) {
	s.handleLifecycleEnd(w, r, v1alpha1.ValidityModeSession)
}

func (s *Server) handleLifecycleEnd(w http.ResponseWriter, r *http.Request, mode v1alpha1.ValidityMode) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeHTTPJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !peer.IsJSONContentType(r.Header.Get("Content-Type")) {
		writeHTTPJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	token, err := identity.ExtractBearerToken(r)
	if err != nil {
		writeHTTPJSONError(w, http.StatusUnauthorized, "missing or malformed bearer token")
		return
	}

	caller, err := s.resolver.ResolveDirectToken(r.Context(), token)
	if err != nil {
		switch {
		case errors.Is(err, identity.ErrUnauthorizedSubject), errors.Is(err, identity.ErrInvalidPodState):
			s.logger.Warn("rejected unauthorized or invalid pod lifecycle request",
				slog.String("mode", string(mode)),
				slog.String("error", err.Error()),
			)
			writeHTTPJSONError(w, http.StatusForbidden, "caller not authorized or pod not enrolled")
		default:
			s.logger.Warn("rejected unauthenticated lifecycle request",
				slog.String("mode", string(mode)),
				slog.String("error", err.Error()),
			)
			writeHTTPJSONError(w, http.StatusUnauthorized, "authentication failed")
		}
		return
	}
	if caller == nil || caller.Namespace == "" || caller.PodUID == "" {
		writeHTTPJSONError(w, http.StatusUnauthorized, "authentication failed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxLifecycleBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeHTTPJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeHTTPJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	body, err := decodeStrictJSONObject[lifecycleEndRequest](rawBody, false, validateExactKeysFunc(lifecycleAllowedKeys))
	if err != nil {
		writeHTTPJSONError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	if !isValidSessionID(body.SessionID) {
		writeHTTPJSONError(w, http.StatusBadRequest, "session_id must be a non-empty printable string without leading/trailing whitespace")
		return
	}

	count, err := s.revoker.RevokeSession(r.Context(), caller.Namespace, caller.PodUID, body.SessionID, mode)
	if err != nil {
		s.logger.Error("lifecycle session revocation failed",
			slog.String("namespace", caller.Namespace),
			slog.String("pod_uid", string(caller.PodUID)),
			slog.String("session_id", body.SessionID),
			slog.String("mode", string(mode)),
			slog.String("error", err.Error()),
		)
		writeHTTPJSONError(w, http.StatusInternalServerError, "failed to revoke session grants")
		return
	}

	writeHTTPJSON(w, http.StatusOK, LifecycleEndResponse{
		RevokedCount: count,
		SessionID:    body.SessionID,
		Mode:         mode,
	})
}

func isValidSessionID(s string) bool {
	if s == "" || len(s) > maxSessionIDLen || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func writeHTTPJSONError(w http.ResponseWriter, status int, msg string) {
	writeHTTPJSON(w, status, httpErrorResponse{Error: msg})
}

func writeHTTPJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
