package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/jsonstrict"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/peer"
)

const (
	extraPodNameKey = "authentication.kubernetes.io/pod-name"
	extraPodUIDKey  = "authentication.kubernetes.io/pod-uid"
	saUserPrefix    = "system:serviceaccount:"

	maxAttestBodyBytes = 256 << 10 // 256 KiB
	maxSessionIDLen    = 256
	maxUserPromptBytes = 64 << 10 // 64 KiB

	// maxAttestJSONDepth bounds attestation envelope nesting (shared-parser
	// semantics: the top-level value is depth 0; deeper values are rejected).
	maxAttestJSONDepth = 64
)

// attestEnvelopeAllowedKeys is the EXACT case-sensitive top-level allowlist for
// POST /api/v1/attest (PLAN.md §4.2). encoding/json case-folding is defeated by
// checking structural keys before typed decoding (ADR 0009; PLAN.md §3.1).
var attestEnvelopeAllowedKeys = []string{"tool_name", "tool_input", "session_id", "user_prompt"}

// PeerAttestationPopper abstracts sibling-replica RAM lookup and non-destructive
// hash inspection for Active-Active HA attestation resolution.
type PeerAttestationPopper interface {
	PopAttestation(ctx context.Context, attestationID, toolName, canonicalInputHash string) (*attest.Record, error)
	InspectHashAcrossPeers(ctx context.Context, toolName, canonicalInputHash string) ([]peer.PeerHashCandidate, error)
	PopAttestationFromPeer(ctx context.Context, peerAddr, attestationID, toolName, canonicalInputHash string) (*attest.Record, error)
}

var (
	_ PeerAttestationPopper = (*peer.Client)(nil)
	_ Resolver              = (*OutOfBandHookAttestor)(nil)
)

// AttestRequest is the JSON body accepted by POST /api/v1/attest (PLAN.md §4.2).
type AttestRequest struct {
	ToolName   string          `json:"tool_name"`
	ToolInput  json.RawMessage `json:"tool_input"`
	SessionID  string          `json:"session_id"`
	UserPrompt string          `json:"user_prompt,omitempty"`
}

// LogValue implements slog.LogValuer and strictly redacts UserPrompt.
func (r AttestRequest) LogValue() slog.Value {
	promptVal := ""
	if r.UserPrompt != "" {
		promptVal = logging.RedactedValue
	}
	return slog.GroupValue(
		slog.String("tool_name", r.ToolName),
		slog.String("session_id", r.SessionID),
		slog.String("user_prompt", promptVal),
	)
}

// String implements fmt.Stringer with UserPrompt redacted.
func (r AttestRequest) String() string {
	return fmt.Sprintf("AttestRequest{tool=%s session=%s userPrompt=%s}",
		r.ToolName, r.SessionID, logging.RedactedValue)
}

// GoString implements fmt.GoStringer so %#v formatting never leaks UserPrompt.
func (r AttestRequest) GoString() string {
	return r.String()
}

// AttestResponse is the JSON body returned by POST /api/v1/attest.
type AttestResponse struct {
	AttestationID string    `json:"attestation_id"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type attestErrorResponse struct {
	Error string `json:"error"`
}

// AttestorOption configures OutOfBandHookAttestor.
type AttestorOption func(*OutOfBandHookAttestor)

// WithPeerClient attaches the sibling peer client used on local attestation miss
// and cross-replica collision inspection.
func WithPeerClient(p PeerAttestationPopper) AttestorOption {
	return func(a *OutOfBandHookAttestor) {
		a.peerClient = p
	}
}

// WithLogger configures the structured logger used by OutOfBandHookAttestor.
func WithLogger(logger *slog.Logger) AttestorOption {
	return func(a *OutOfBandHookAttestor) {
		if logger != nil {
			a.logger = logger
		}
	}
}

// WithClock overrides the time source used by OutOfBandHookAttestor.
func WithClock(fn func() time.Time) AttestorOption {
	return func(a *OutOfBandHookAttestor) {
		if fn != nil {
			a.now = fn
		}
	}
}

// OutOfBandHookAttestor implements Resolver and the POST /api/v1/attest HTTP
// handler per PLAN.md §§3.2, 3.3, 4.1, and 4.2.
type OutOfBandHookAttestor struct {
	cfg           *config.Config
	tokenReviewer peer.TokenReviewClient
	cachedReader  client.Reader
	apiReader     client.Reader
	store         attest.Store
	peerClient    PeerAttestationPopper
	logger        *slog.Logger
	now           func() time.Time
}

// NewOutOfBandHookAttestor constructs an OutOfBandHookAttestor.
func NewOutOfBandHookAttestor(
	cfg *config.Config,
	tokenReviewer peer.TokenReviewClient,
	cachedReader client.Reader,
	apiReader client.Reader,
	store attest.Store,
	opts ...AttestorOption,
) (*OutOfBandHookAttestor, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	if tokenReviewer == nil {
		return nil, errors.New("token reviewer is required")
	}
	if cachedReader == nil && apiReader == nil {
		return nil, errors.New("at least one Kubernetes pod reader is required")
	}
	if store == nil {
		return nil, errors.New("attestation store is required")
	}

	a := &OutOfBandHookAttestor{
		cfg:           cfg,
		tokenReviewer: tokenReviewer,
		cachedReader:  cachedReader,
		apiReader:     apiReader,
		store:         store,
		logger:        slog.Default(),
		now:           time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a, nil
}

// ResolveDirectToken executes Layer 2 (TokenReview audience + AUTHORIZED_SUBJECTS)
// and Layer 3 (live Pod UID-to-pod-id server-side binding) verification.
func (a *OutOfBandHookAttestor) ResolveDirectToken(ctx context.Context, bearerToken string) (*VerifiedCaller, error) {
	if !peer.IsValidBearerTokenValue(bearerToken) {
		return nil, ErrUnauthenticated
	}
	if len(a.cfg.AllowedAudiences) == 0 || len(a.cfg.AuthorizedSubjects) == 0 {
		return nil, ErrUnauthorizedSubject
	}

	tr := &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     bearerToken,
			Audiences: slices.Clone(a.cfg.AllowedAudiences),
		},
	}
	res, err := a.tokenReviewer.Create(ctx, tr, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: tokenreview request failed: %w", ErrUnauthenticated, err)
	}
	if res == nil || !res.Status.Authenticated || res.Status.Error != "" {
		return nil, ErrUnauthenticated
	}
	if !peer.HasMatchingAudience(res.Status.Audiences, a.cfg.AllowedAudiences) {
		return nil, fmt.Errorf("%w: token audience mismatch", ErrUnauthenticated)
	}

	ns, sa, ok := parseServiceAccountUsername(res.Status.User.Username)
	if !ok {
		return nil, fmt.Errorf("%w: subject is not a Kubernetes ServiceAccount", ErrUnauthenticated)
	}
	if !a.cfg.IsAuthorizedSubject(ns, sa) {
		return nil, fmt.Errorf("%w: %s:%s", ErrUnauthorizedSubject, ns, sa)
	}

	podName, ok := singleExtraValue(res.Status.User.Extra, extraPodNameKey)
	if !ok {
		return nil, fmt.Errorf("%w: missing or ambiguous %s claim", ErrInvalidPodState, extraPodNameKey)
	}
	podUIDStr, ok := singleExtraValue(res.Status.User.Extra, extraPodUIDKey)
	if !ok {
		return nil, fmt.Errorf("%w: missing or ambiguous %s claim", ErrInvalidPodState, extraPodUIDKey)
	}
	tokenPodUID := types.UID(podUIDStr)

	pod, err := a.fetchVerifiedPod(ctx, ns, podName, tokenPodUID)
	if err != nil {
		return nil, err
	}

	if pod.UID != tokenPodUID {
		return nil, fmt.Errorf("%w: pod UID mismatch", ErrInvalidPodState)
	}
	if pod.DeletionTimestamp != nil {
		return nil, fmt.Errorf("%w: pod is terminating", ErrInvalidPodState)
	}
	if pod.Status.Phase != corev1.PodRunning {
		return nil, fmt.Errorf("%w: pod phase %q is not Running", ErrInvalidPodState, pod.Status.Phase)
	}

	enrolledKey := a.cfg.LabelKey(config.LabelEnrolledSuffix)
	if pod.Labels[enrolledKey] != "true" {
		return nil, fmt.Errorf("%w: pod is not enrolled", ErrInvalidPodState)
	}

	podIDKey := a.cfg.LabelKey(config.LabelPodIDSuffix)
	podID := pod.Labels[podIDKey]
	if !IsValidUUIDv4(podID) {
		return nil, fmt.Errorf("%w: pod missing valid UUIDv4 %s label", ErrInvalidPodState, podIDKey)
	}

	// A direct bearer resolution carries no attestation and therefore no
	// prompt evidence: Missing provenance (ADR 0016 §2).
	return &VerifiedCaller{
		Namespace:      ns,
		PodName:        podName,
		PodUID:         pod.UID,
		PodID:          podID,
		ServiceAccount: sa,
		PromptTrust:    PromptTrustMissing,
	}, nil
}

func (a *OutOfBandHookAttestor) fetchVerifiedPod(ctx context.Context, ns, podName string, expectedUID types.UID) (*corev1.Pod, error) {
	key := types.NamespacedName{Namespace: ns, Name: podName}
	var pod corev1.Pod

	if a.cachedReader != nil {
		err := a.cachedReader.Get(ctx, key, &pod)
		if err == nil && pod.UID == expectedUID {
			return &pod, nil
		}
		if err != nil && !apierrors.IsNotFound(err) {
			if a.apiReader == nil {
				return nil, fmt.Errorf("%w: pod lookup failed: %w", ErrInvalidPodState, err)
			}
		}
	}

	if a.apiReader != nil {
		var directPod corev1.Pod
		if err := a.apiReader.Get(ctx, key, &directPod); err != nil {
			return nil, fmt.Errorf("%w: direct pod lookup failed: %w", ErrInvalidPodState, err)
		}
		return &directPod, nil
	}

	if pod.Name != "" {
		return &pod, nil
	}
	return nil, fmt.Errorf("%w: pod not found", ErrInvalidPodState)
}

// HandleAttest serves POST /api/v1/attest for PreToolUse harness hooks.
func (a *OutOfBandHookAttestor) HandleAttest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAttestError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !peer.IsJSONContentType(r.Header.Get("Content-Type")) {
		writeAttestError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	token, err := ExtractBearerToken(r)
	if err != nil {
		writeAttestError(w, http.StatusUnauthorized, "missing or malformed bearer token")
		return
	}

	caller, err := a.ResolveDirectToken(r.Context(), token)
	if err != nil {
		switch {
		case errors.Is(err, ErrUnauthorizedSubject), errors.Is(err, ErrInvalidPodState):
			a.logger.Warn("rejected unauthorized or invalid pod attestation", "error", err)
			writeAttestError(w, http.StatusForbidden, "caller not authorized or pod not enrolled")
		default:
			a.logger.Warn("rejected unauthenticated attestation", "error", err)
			writeAttestError(w, http.StatusUnauthorized, "authentication failed")
		}
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAttestBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeAttestError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeAttestError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}

	// Structural strict parse BEFORE typed decoding: one JSON object, no
	// trailing data, duplicate-free exact keys at every nesting level, bounded
	// depth. encoding/json alone accepts duplicate exact top-level keys
	// (last-wins) and case-folded field names (ADR 0009; PLAN.md §3.1).
	envelope, err := jsonstrict.ParseObject(rawBody, jsonstrict.Limits{
		MaxBytes: maxAttestBodyBytes,
		MaxDepth: maxAttestJSONDepth,
	})
	if err != nil {
		if errors.Is(err, jsonstrict.ErrTooLarge) {
			writeAttestError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeAttestError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	for key := range envelope {
		if !slices.Contains(attestEnvelopeAllowedKeys, key) {
			writeAttestError(w, http.StatusBadRequest, "invalid JSON request body")
			return
		}
	}

	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.DisallowUnknownFields()
	var req AttestRequest
	if err := dec.Decode(&req); err != nil {
		writeAttestError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}

	if !isValidSessionID(req.SessionID) {
		writeAttestError(w, http.StatusBadRequest, "session_id must be a non-empty printable string without leading/trailing whitespace")
		return
	}

	normalizedTool, presetID, inputHash, err := attest.CanonicalizeAndHash(req.ToolName, req.ToolInput)
	if err != nil {
		writeAttestError(w, http.StatusBadRequest, "invalid tool_name or tool_input")
		return
	}
	if presetID != "" {
		writeAttestError(w, http.StatusBadRequest, "tool_input must not pre-set _attestation_id")
		return
	}

	// UserPrompt is strictly forbidden on tools other than request_network_access (PLAN.md §4.2).
	if normalizedTool != attest.ToolRequestNetworkAccess && req.UserPrompt != "" {
		writeAttestError(w, http.StatusBadRequest, "user_prompt is only permitted for request_network_access")
		return
	}
	if len(req.UserPrompt) > maxUserPromptBytes {
		writeAttestError(w, http.StatusBadRequest, "user_prompt exceeds maximum permitted size")
		return
	}

	attestID, err := attest.NewID()
	if err != nil {
		a.logger.Error("failed to generate attestation ID", "error", err)
		writeAttestError(w, http.StatusInternalServerError, "failed to create attestation")
		return
	}

	// Prompt-provenance trust stamping (ADR 0016 §2, ADR 0018): a prompt with
	// visible content on request_network_access is in-agent CAPTURED evidence
	// and stamps Unverified; an absent, empty, or whitespace/invisible-only
	// user_prompt carries no evidence, clears req.UserPrompt, and stamps
	// Missing (never rejecting with HTTP 400). Nothing under the current
	// topology may stamp Verified: TokenReview authenticates the caller, never
	// the prompt body (PLAN.md §2.4).
	promptTrust := attest.PromptTrustMissing
	if normalizedTool == attest.ToolRequestNetworkAccess && attest.HasVisiblePromptContent(req.UserPrompt) {
		promptTrust = attest.PromptTrustUnverified
	} else {
		req.UserPrompt = ""
	}

	expiresAt := a.now().UTC().Add(a.cfg.AttestationTTL)
	rec := attest.Record{
		ID:                 attestID,
		ToolName:           normalizedTool,
		CanonicalInputHash: inputHash,
		Namespace:          caller.Namespace,
		PodName:            caller.PodName,
		PodUID:             caller.PodUID,
		PodID:              caller.PodID,
		ServiceAccount:     caller.ServiceAccount,
		SessionID:          req.SessionID,
		UserPrompt:         req.UserPrompt,
		PromptTrust:        promptTrust,
		ExpiresAt:          expiresAt,
	}

	if err := a.store.Put(r.Context(), rec); err != nil {
		a.logger.Warn("failed to store attestation", "caller", caller, "tool_name", normalizedTool, "error", err)
		writeAttestError(w, http.StatusServiceUnavailable, "attestation store unavailable")
		return
	}

	a.logger.Debug("stored hook attestation",
		"caller", caller,
		"tool_name", normalizedTool,
		"session_id", req.SessionID,
		"expires_at", expiresAt,
	)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(AttestResponse{
		AttestationID: attestID,
		ExpiresAt:     expiresAt,
	})
}

// AttestHandler returns HandleAttest as an http.Handler.
func (a *OutOfBandHookAttestor) AttestHandler() http.Handler {
	return http.HandlerFunc(a.HandleAttest)
}

// ResolveMCPCall resolves the verified caller identity for an incoming MCP tool
// invocation by atomically popping a single-use hook attestation from local RAM
// or sibling peer replicas. When no _attestation_id is present and a peerClient
// is configured, it inspects local + all sibling replicas non-destructively
// first (failing closed on any peer error or cross-pod collision) before
// consuming a single chosen candidate by exact ID.
// Client HTTP headers and IP addresses in r are NEVER trusted for identity.
func (a *OutOfBandHookAttestor) ResolveMCPCall(ctx context.Context, _ *http.Request, toolName string, rawArgs json.RawMessage) (*VerifiedCaller, error) {
	args := rawArgs
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}

	normalizedTool, attestationID, inputHash, err := attest.CanonicalizeAndHash(toolName, args)
	if err != nil {
		return nil, fmt.Errorf("canonicalize MCP tool call: %w", err)
	}

	var rec *attest.Record
	if attestationID != "" {
		rec, err = a.store.PopByID(ctx, attestationID, normalizedTool, inputHash)
		if errors.Is(err, attest.ErrNotFound) && a.peerClient != nil {
			rec, err = a.peerClient.PopAttestation(ctx, attestationID, normalizedTool, inputHash)
		}
	} else {
		rec, err = a.resolveByInputHash(ctx, normalizedTool, inputHash)
	}
	if err != nil {
		return nil, fmt.Errorf("consume hook attestation: %w", err)
	}

	// Defense-in-depth validation on popped record.
	if rec == nil ||
		rec.ToolName != normalizedTool ||
		rec.CanonicalInputHash != inputHash ||
		rec.Namespace == "" ||
		rec.PodName == "" ||
		rec.PodUID == "" ||
		!IsValidUUIDv4(rec.PodID) ||
		rec.ServiceAccount == "" ||
		rec.SessionID == "" {
		return nil, fmt.Errorf("%w: popped attestation missing required verified fields", ErrInvalidPodState)
	}
	if !rec.ExpiresAt.After(a.now()) {
		return nil, attest.ErrNotFound
	}
	if normalizedTool != attest.ToolRequestNetworkAccess && rec.UserPrompt != "" {
		return nil, fmt.Errorf("%w: unexpected user_prompt on non-request tool", attest.ErrInvalidInput)
	}

	// Prompt-provenance trust copying (ADR 0016 §2): the stamped trust level
	// transfers verbatim onto the resolved caller together with the exact
	// attested prompt bytes. Fail closed on absence or mismatch: an unstamped
	// record (legacy peer replica or direct store insertion) normalizes to
	// Missing, and trust/evidence consistency is enforced so a record can never
	// carry prompt text without its provenance stamp or claim provenance
	// without evidence.
	trust := rec.PromptTrust
	if trust == "" {
		trust = PromptTrustMissing
	}
	switch trust {
	case PromptTrustUnverified:
		if !attest.HasVisiblePromptContent(rec.UserPrompt) {
			return nil, fmt.Errorf("%w: attestation claims unverified prompt provenance without visible prompt evidence", attest.ErrInvalidInput)
		}
	case PromptTrustMissing:
		if rec.UserPrompt != "" {
			return nil, fmt.Errorf("%w: attestation carries prompt evidence without a provenance stamp", attest.ErrInvalidInput)
		}
	default:
		// Includes the RESERVED PromptTrustVerified: no current-topology code
		// path produces it, so a record claiming it is untrusted and fails
		// closed rather than laundering a fabricated provenance claim.
		return nil, fmt.Errorf("%w: attestation carries unsupported prompt provenance", attest.ErrInvalidInput)
	}

	return &VerifiedCaller{
		Namespace:      rec.Namespace,
		PodName:        rec.PodName,
		PodUID:         rec.PodUID,
		PodID:          rec.PodID,
		ServiceAccount: rec.ServiceAccount,
		SessionID:      rec.SessionID,
		UserPrompt:     rec.UserPrompt,
		PromptTrust:    trust,
	}, nil
}

func (a *OutOfBandHookAttestor) resolveByInputHash(ctx context.Context, toolName, inputHash string) (*attest.Record, error) {
	if a.peerClient == nil {
		return a.store.PopByInputHash(ctx, toolName, inputHash)
	}

	inspector, ok := a.store.(attest.HashInspector)
	if !ok {
		return nil, errors.New("attestation store does not implement HashInspector for multi-replica hash resolution")
	}

	localCands, err := inspector.InspectByInputHash(ctx, toolName, inputHash)
	if err != nil {
		return nil, err
	}
	peerCands, err := a.peerClient.InspectHashAcrossPeers(ctx, toolName, inputHash)
	if err != nil {
		return nil, err
	}

	type locatedCandidate struct {
		peerAddr string // empty means local store
		cand     attest.HashCandidate
	}
	all := make([]locatedCandidate, 0, len(localCands)+len(peerCands))
	for _, c := range localCands {
		all = append(all, locatedCandidate{cand: c})
	}
	for _, pc := range peerCands {
		all = append(all, locatedCandidate{peerAddr: pc.PeerAddr, cand: pc.Candidate})
	}

	if len(all) == 0 {
		return nil, attest.ErrNotFound
	}

	// Fail closed without deleting ANY record if >= 2 candidates across local +
	// peers belong to different PodUIDs.
	firstUID := all[0].cand.PodUID
	for _, item := range all[1:] {
		if item.cand.PodUID != firstUID {
			return nil, attest.ErrHashCollision
		}
	}

	// All matching candidates belong to a single PodUID: choose the single
	// earliest candidate and atomically pop ONLY that one by exact ID.
	chosen := all[0]
	for _, item := range all[1:] {
		if item.cand.ExpiresAt.Before(chosen.cand.ExpiresAt) ||
			(item.cand.ExpiresAt.Equal(chosen.cand.ExpiresAt) && item.cand.Seq < chosen.cand.Seq) {
			chosen = item
		}
	}
	if chosen.peerAddr == "" {
		return a.store.PopByID(ctx, chosen.cand.ID, toolName, inputHash)
	}
	return a.peerClient.PopAttestationFromPeer(ctx, chosen.peerAddr, chosen.cand.ID, toolName, inputHash)
}

func parseServiceAccountUsername(username string) (namespace, serviceAccount string, ok bool) {
	if !strings.HasPrefix(username, saUserPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(username, saUserPrefix)
	ns, sa, found := strings.Cut(rest, ":")
	if !found || ns == "" || sa == "" || strings.Contains(sa, ":") {
		return "", "", false
	}
	return ns, sa, true
}

func singleExtraValue(extra map[string]authenticationv1.ExtraValue, key string) (string, bool) {
	vals := extra[key]
	if len(vals) != 1 {
		return "", false
	}
	v := strings.TrimSpace(vals[0])
	if v == "" || v != vals[0] {
		return "", false
	}
	return v, true
}

func isValidSessionID(s string) bool {
	if s == "" || len(s) > maxSessionIDLen || strings.TrimSpace(s) != s {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func writeAttestError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(attestErrorResponse{Error: msg})
}
