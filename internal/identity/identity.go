// Package identity implements server-side Kubernetes TokenReview caller
// verification, Layer 2 subject allowlisting, Layer 3 live Pod UID-to-pod-id
// binding, and OutOfBandHookAttestor for MCP tool calls.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/peer"
)

var (
	// ErrUnauthenticated indicates missing, malformed, or unauthenticated credentials.
	ErrUnauthenticated = errors.New("caller unauthenticated")
	// ErrUnauthorizedSubject indicates a valid token whose (namespace, serviceAccount)
	// is not in AUTHORIZED_SUBJECTS.
	ErrUnauthorizedSubject = errors.New("service account subject is not authorized")
	// ErrInvalidPodState indicates the backing Pod is missing, terminating,
	// non-Running, UID-mismatched, unenrolled, or missing a valid UUIDv4 pod-id.
	ErrInvalidPodState = errors.New("caller pod failed live enrollment or UID verification")
)

// VerifiedCaller represents a server-side verified enrolled agent Pod caller
// (PLAN.md §4.1).
type VerifiedCaller struct {
	Namespace      string
	PodName        string
	PodUID         types.UID
	PodID          string // immutable UUIDv4 from karinokagi.jjgadgets.tech/pod-id
	ServiceAccount string
	SessionID      string
	UserPrompt     string // populated in RAM only for request_network_access; never persisted
	// PromptTrust is the server-derived prompt-provenance trust level copied
	// from the consumed attestation record (ADR 0014 §2). The trust level is
	// not secret (only the prompt text is) and MAY be rendered by the redacting
	// formatters below; UserPrompt stays redacted.
	PromptTrust PromptTrust
}

// LogValue implements slog.LogValuer and strictly redacts UserPrompt so user
// prompts can never leak into structured logs (for both value and pointer callers).
func (c VerifiedCaller) LogValue() slog.Value {
	promptVal := ""
	if c.UserPrompt != "" {
		promptVal = logging.RedactedValue
	}
	return slog.GroupValue(
		slog.String("namespace", c.Namespace),
		slog.String("pod_name", c.PodName),
		slog.String("pod_uid", string(c.PodUID)),
		slog.String("pod_id", c.PodID),
		slog.String("service_account", c.ServiceAccount),
		slog.String("session_id", c.SessionID),
		slog.String("user_prompt", promptVal),
		slog.String("prompt_trust", string(c.PromptTrust)),
	)
}

// String implements fmt.Stringer with UserPrompt redacted. The prompt
// provenance trust level is not secret and MAY be rendered.
func (c VerifiedCaller) String() string {
	return fmt.Sprintf("VerifiedCaller{ns=%s pod=%s uid=%s podID=%s sa=%s session=%s userPrompt=%s promptTrust=%s}",
		c.Namespace, c.PodName, c.PodUID, c.PodID, c.ServiceAccount, c.SessionID, logging.RedactedValue, c.PromptTrust)
}

// GoString implements fmt.GoStringer so %#v formatting never leaks UserPrompt.
func (c VerifiedCaller) GoString() string {
	return c.String()
}

// Resolver resolves verified caller identity for MCP tool calls and direct
// bearer-authenticated hook/lifecycle calls (PLAN.md §4.1).
type Resolver interface {
	ResolveMCPCall(ctx context.Context, r *http.Request, toolName string, rawArgs json.RawMessage) (*VerifiedCaller, error)
	ResolveDirectToken(ctx context.Context, bearerToken string) (*VerifiedCaller, error)
}

// ExtractBearerToken extracts a strict RFC 6750 Bearer token from the HTTP
// Authorization header, enforcing length and character bounds.
func ExtractBearerToken(r *http.Request) (string, error) {
	if r == nil {
		return "", ErrUnauthenticated
	}
	tok, err := peer.ExtractBearerTokenFromHeader(r.Header.Get("Authorization"))
	if err != nil {
		return "", ErrUnauthenticated
	}
	return tok, nil
}

// IsValidUUIDv4 reports whether s matches lowercase RFC 4122 UUIDv4
// (^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$).
func IsValidUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range 36 {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}
