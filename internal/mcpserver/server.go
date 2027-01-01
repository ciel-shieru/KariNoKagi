package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	k8svalidation "k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/review/llm"
	"karinokagi.jjgadgets.tech/internal/validation"
)

const (
	// PathMCP is the stateless Streamable-HTTP MCP endpoint path.
	PathMCP = "/mcp"
	// PathLifecycleTurnEnd is the turn-end lifecycle revocation HTTP endpoint.
	PathLifecycleTurnEnd = "/api/v1/lifecycle/turn-end"
	// PathLifecycleSessEnd is the session-end lifecycle revocation HTTP endpoint.
	PathLifecycleSessEnd = "/api/v1/lifecycle/session-end"

	// DefaultMaxMCPRequestBodyBytes caps incoming /mcp HTTP POST bodies.
	DefaultMaxMCPRequestBodyBytes int64 = 256 << 10 // 256 KiB
	// DefaultMaxLifecycleRequestBodyBytes caps incoming /api/v1/lifecycle/* bodies.
	DefaultMaxLifecycleRequestBodyBytes int64 = 64 << 10 // 64 KiB

	// DefaultListLimit is the default page size for list_denied and list_expired.
	DefaultListLimit = 50
	// MaxListLimit is the maximum allowed limit for list_denied and list_expired.
	MaxListLimit = 100

	defaultPolicyApplyTimeout = 30 * time.Second
	defaultProgressInterval   = 15 * time.Second
	humanReviewWaitGrace      = 30 * time.Second
	promptCleanupTimeout      = 5 * time.Second
	orphanDeleteTimeout       = 5 * time.Second
	maxSessionIDLen           = 256

	reviewerCodeValidator = "code-validator"
	reviewerLLM           = "llm"

	// Static fail-closed deny reasons for human review staging failures. These
	// are fixed strings: they never reflect prompts, capacity internals, or any
	// untrusted input (AGENTS.md rules 1-2).
	humanReviewPromptEvidenceRequiredMessage = "request denied: human review requires prompt evidence"
	humanReviewPromptStageFailedMessage      = "request denied: failed to stage review prompt for human review"
	// humanEscalationUnavailableMessage denies any human escalation that cannot
	// reach a human (no constructed notifier). Static and non-sensitive: it
	// never reflects prompts, notifier internals, or untrusted input (PLAN.md
	// 3.6 item 7 / ADR 0014 §4).
	humanEscalationUnavailableMessage = "request denied: human escalation unavailable"
	// missingPromptProvenance* apply the deterministic server-side prompt-provenance
	// trust rules (ADR 0014 §3; PLAN.md §5.1 WP1): Missing provenance is NEVER
	// allow-routable. Static and non-sensitive: they never reflect prompts or
	// untrusted input (AGENTS.md rules 1-2).
	missingPromptProvenanceDenyMessage = "request denied: missing prompt provenance does not permit automatic allow"
	// missingPromptProvenanceEscalationReason labels a Missing-trust conversion
	// escalated through runHumanReview (its existing guards deny statically
	// when escalation cannot reach a human or there is no prompt evidence to
	// retain — no evidence-less PendingReview).
	missingPromptProvenanceEscalationReason = "missing prompt provenance: automatic allow not permitted"
	// llmItemsCapExceededDenyMessage is the static deny reason when the
	// validated request expands to more permission items than the reviewer can
	// assess (ADR 0014 §6: deterministic fail-closed deny — never truncation,
	// never ask-human: escalation-DoS avoidance). Static and non-sensitive:
	// it never reflects prompts, item evidence, or untrusted input
	// (AGENTS.md rules 1-2).
	llmItemsCapExceededDenyMessage = "request denied: the validated request expands to more permission items than the reviewer can assess"
)

type httpRequestContextKey struct{}

func withHTTPRequest(ctx context.Context, r *http.Request) context.Context {
	return context.WithValue(ctx, httpRequestContextKey{}, r)
}

func httpRequestFromContext(ctx context.Context) *http.Request {
	r, _ := ctx.Value(httpRequestContextKey{}).(*http.Request)
	return r
}

// Dependencies bundles all collaborators required by Server.
type Dependencies struct {
	Config                *config.Config
	K8sClient             client.Client
	Resolver              identity.Resolver
	Validator             RequestValidator
	LLMReviewer           LLMReviewer
	PromptStore           *attest.PromptStore
	PromptCleaner         PromptCleaner
	Revoker               Revoker
	Watcher               NARWatcher
	Logger                *slog.Logger
	Clock                 func() time.Time
	MaxMCPBodyBytes       int64
	MaxLifecycleBodyBytes int64
	PolicyApplyTimeout    time.Duration
	ProgressInterval      time.Duration
	WatchPollInterval     time.Duration
	// HumanEscalationAvailable reports whether the composition root (WireManager)
	// successfully CONSTRUCTED a human notification provider. When false, no
	// ask-human escalation can reach a human, so runHumanReview denies with a
	// static reason BEFORE any NAR creation (PLAN.md 3.6 item 7 / ADR 0014 §4).
	HumanEscalationAvailable bool
}

// Server serves KariNoKagi's stateless Streamable-HTTP MCP tools and lifecycle
// revocation HTTP endpoints.
type Server struct {
	cfg                   *config.Config
	k8sClient             client.Client
	resolver              identity.Resolver
	validator             RequestValidator
	llmReviewer           LLMReviewer
	promptStore           *attest.PromptStore
	promptCleaner         PromptCleaner
	revoker               Revoker
	watcher               NARWatcher
	logger                *slog.Logger
	now                   func() time.Time
	maxMCPBodyBytes       int64
	maxLifecycleBodyBytes int64
	policyApplyTimeout    time.Duration
	progressInterval      time.Duration

	// humanEscalationAvailable mirrors Dependencies.HumanEscalationAvailable:
	// whether a human notification provider was constructed at wiring time.
	humanEscalationAvailable bool

	mcpServer         *mcp.Server
	streamableHandler http.Handler
}

// RequestNetworkAccessResult is the JSON tool output for request_network_access (PLAN.md §5.1).
type RequestNetworkAccessResult struct {
	RequestID     string                `json:"request_id"`
	Action        string                `json:"action"`
	Justification string                `json:"justification"`
	ValidityMode  v1alpha1.ValidityMode `json:"validity_mode"`
	ExpiresAt     *time.Time            `json:"expires_at,omitempty"`
}

// ActiveGrantItem is a single entry returned by list_active_network_access.
type ActiveGrantItem struct {
	RequestID     string                   `json:"request_id"`
	Destination   v1alpha1.DestinationSpec `json:"destination"`
	Ports         []v1alpha1.PortSpec      `json:"ports"`
	ValidityMode  v1alpha1.ValidityMode    `json:"validity_mode"`
	SessionID     string                   `json:"session_id,omitempty"`
	GrantedAt     *time.Time               `json:"granted_at,omitempty"`
	ExpiresAt     *time.Time               `json:"expires_at,omitempty"`
	Justification string                   `json:"justification"`
}

// ListActiveResult is the JSON tool output for list_active_network_access.
type ListActiveResult struct {
	Grants []ActiveGrantItem `json:"grants"`
}

// DeniedGrantItem is a single entry returned by list_denied_network_access.
type DeniedGrantItem struct {
	RequestID           string                   `json:"request_id"`
	Destination         v1alpha1.DestinationSpec `json:"destination"`
	Ports               []v1alpha1.PortSpec      `json:"ports"`
	DeniedAt            *time.Time               `json:"denied_at,omitempty"`
	ReviewerSource      string                   `json:"reviewer_source"`
	DenialJustification string                   `json:"denial_justification"`
}

// ListDeniedResult is the JSON tool output for list_denied_network_access.
type ListDeniedResult struct {
	Denied []DeniedGrantItem `json:"denied"`
}

// ExpiredGrantItem is a single entry returned by list_expired_network_access.
type ExpiredGrantItem struct {
	RequestID         string                     `json:"request_id"`
	Destination       v1alpha1.DestinationSpec   `json:"destination"`
	Ports             []v1alpha1.PortSpec        `json:"ports"`
	ExpiredAt         *time.Time                 `json:"expired_at,omitempty"`
	TerminationReason v1alpha1.TerminationReason `json:"termination_reason"`
}

// ListExpiredResult is the JSON tool output for list_expired_network_access.
type ListExpiredResult struct {
	Expired []ExpiredGrantItem `json:"expired"`
}

// RevokeNetworkAccessResult is the JSON tool output for revoke_network_access.
type RevokeNetworkAccessResult struct {
	RequestID string `json:"request_id"`
	Revoked   bool   `json:"revoked"`
}

// NewServer constructs KariNoKagi's stateless MCP and lifecycle HTTP server,
// failing closed if any mandatory dependency is missing.
func NewServer(deps Dependencies) (*Server, error) {
	if deps.Config == nil {
		return nil, errors.New("mcpserver: config must not be nil")
	}
	if deps.K8sClient == nil {
		return nil, errors.New("mcpserver: kubernetes client must not be nil")
	}
	if deps.Resolver == nil {
		return nil, errors.New("mcpserver: identity resolver must not be nil")
	}
	if deps.Validator == nil {
		return nil, errors.New("mcpserver: request validator must not be nil")
	}
	if deps.PromptStore == nil {
		return nil, errors.New("mcpserver: prompt store must not be nil")
	}
	if deps.Revoker == nil {
		return nil, errors.New("mcpserver: revoker must not be nil")
	}
	if deps.Config.ReviewMode == config.ReviewModeLLM && deps.LLMReviewer == nil {
		return nil, errors.New("mcpserver: llm reviewer is required when REVIEW_MODE=llm")
	}

	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	clock := deps.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	maxMCP := deps.MaxMCPBodyBytes
	if maxMCP <= 0 {
		maxMCP = DefaultMaxMCPRequestBodyBytes
	}
	maxLifecycle := deps.MaxLifecycleBodyBytes
	if maxLifecycle <= 0 {
		maxLifecycle = DefaultMaxLifecycleRequestBodyBytes
	}
	policyTimeout := deps.PolicyApplyTimeout
	if policyTimeout <= 0 {
		policyTimeout = defaultPolicyApplyTimeout
	}
	progressInterval := deps.ProgressInterval
	if progressInterval <= 0 {
		progressInterval = defaultProgressInterval
	}
	watcher := deps.Watcher
	if watcher == nil {
		watcher = NewClientNARWatcher(deps.K8sClient, WithPollInterval(deps.WatchPollInterval))
	}

	s := &Server{
		cfg:                   deps.Config,
		k8sClient:             deps.K8sClient,
		resolver:              deps.Resolver,
		validator:             deps.Validator,
		llmReviewer:           deps.LLMReviewer,
		promptStore:           deps.PromptStore,
		promptCleaner:         deps.PromptCleaner,
		revoker:               deps.Revoker,
		watcher:               watcher,
		logger:                logger,
		now:                   clock,
		maxMCPBodyBytes:       maxMCP,
		maxLifecycleBodyBytes: maxLifecycle,
		policyApplyTimeout:    policyTimeout,
		progressInterval:      progressInterval,

		humanEscalationAvailable: deps.HumanEscalationAvailable,
	}

	s.mcpServer = mcp.NewServer(
		&mcp.Implementation{
			Name:    "karinokagi",
			Version: "v0.1.0",
		},
		&mcp.ServerOptions{
			Logger: logger,
		},
	)

	s.mcpServer.AddTool(buildRequestNetworkAccessTool(deps.Config), s.handleRequestNetworkAccess)
	s.mcpServer.AddTool(buildListActiveTool(), s.handleListActiveNetworkAccess)
	s.mcpServer.AddTool(buildListDeniedTool(), s.handleListDeniedNetworkAccess)
	s.mcpServer.AddTool(buildListExpiredTool(), s.handleListExpiredNetworkAccess)
	s.mcpServer.AddTool(buildRevokeTool(), s.handleRevokeNetworkAccess)

	s.streamableHandler = mcp.NewStreamableHTTPHandler(
		func(_ *http.Request) *mcp.Server {
			return s.mcpServer
		},
		&mcp.StreamableHTTPOptions{
			Stateless:                    true,
			MaxRequestBodyBytes:          s.maxMCPBodyBytes,
			PropagateRequestCancellation: true,
			Logger:                       s.logger,
		},
	)

	return s, nil
}

// MCPHandler returns the HTTP handler for /mcp that injects *http.Request into
// the request context before delegating to the stateless Streamable-HTTP server.
func (s *Server) MCPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqWithCtx := r.WithContext(withHTTPRequest(r.Context(), r))
		s.streamableHandler.ServeHTTP(w, reqWithCtx)
	})
}

// RegisterRoutes mounts /mcp, /api/v1/lifecycle/turn-end, and
// /api/v1/lifecycle/session-end onto mux.
func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	if mux == nil {
		return
	}
	mux.Handle(PathMCP, s.MCPHandler())
	mux.HandleFunc(PathLifecycleTurnEnd, s.HandleLifecycleTurnEnd)
	mux.HandleFunc(PathLifecycleSessEnd, s.HandleLifecycleSessionEnd)
}

// Strict DTOs for decoding tool arguments without permitting unknown fields.

type requestNetworkAccessInput struct {
	Justification string            `json:"justification"`
	Duration      string            `json:"duration,omitempty"`
	Destination   *destinationInput `json:"destination"`
	Ports         []portInput       `json:"ports"`
	AttestationID string            `json:"_attestation_id,omitempty"`
}

type destinationInput struct {
	FQDN *v1alpha1.FQDNDestination `json:"fqdn,omitempty"`
	CIDR *v1alpha1.CIDRDestination `json:"cidr,omitempty"`
	Pod  *podDestinationInput      `json:"pod,omitempty"`
}

type podDestinationInput struct {
	Targets []podTargetInput `json:"targets"`
}

type podTargetInput struct {
	PodSelector       *metav1.LabelSelector `json:"podSelector"`
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector"`
}

type portInput struct {
	Port     int32             `json:"port"`
	Protocol v1alpha1.Protocol `json:"protocol"`
}

type listActiveInput struct {
	AttestationID string `json:"_attestation_id,omitempty"`
}

type listBoundedInput struct {
	Limit         *int   `json:"limit,omitempty"`
	AttestationID string `json:"_attestation_id,omitempty"`
}

type revokeInput struct {
	RequestID     string `json:"request_id"`
	AttestationID string `json:"_attestation_id,omitempty"`
}

func (s *Server) resolveCaller(ctx context.Context, toolName string, rawArgs json.RawMessage) (*identity.VerifiedCaller, error) {
	httpReq := httpRequestFromContext(ctx)
	caller, err := s.resolver.ResolveMCPCall(ctx, httpReq, toolName, rawArgs)
	if err != nil {
		s.logger.Warn("rejected unverified MCP tool call",
			slog.String("tool", toolName),
			slog.String("error", err.Error()),
		)
		return nil, errors.New("caller authentication or hook attestation failed")
	}
	if caller == nil || caller.Namespace == "" || caller.PodUID == "" || caller.PodID == "" {
		s.logger.Warn("rejected incomplete verified caller identity", slog.String("tool", toolName))
		return nil, errors.New("caller identity verification incomplete")
	}
	return caller, nil
}

func (s *Server) handleRequestNetworkAccess(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	// 1. Pass verbatim raw arguments to ResolveMCPCall for exact JCS canonical hash matching.
	caller, err := s.resolveCaller(ctx, attest.ToolRequestNetworkAccess, req.Params.Arguments)
	if err != nil {
		return toolErrorResult(err.Error()), nil
	}

	// 2. Strict case-sensitive, duplicate-free JSON decode rejecting unknown/forged fields.
	input, err := decodeStrictJSONObject[requestNetworkAccessInput](req.Params.Arguments, false, validateRequestNetworkAccessKeys)
	if err != nil {
		return toolErrorResult("invalid arguments: malformed JSON or unknown field"), nil
	}

	// 3. Build candidate NetworkAccessRequest with SourcePod populated EXCLUSIVELY from caller.
	narName, err := newNARName(s.now().UTC())
	if err != nil {
		s.logger.Error("failed to generate NetworkAccessRequest name", slog.String("error", err.Error()))
		return toolErrorResult("internal error generating request identifier"), nil
	}

	destSpec, destInputErr := convertDestinationInput(input.Destination)
	ports := make([]v1alpha1.PortSpec, 0, len(input.Ports))
	for _, p := range input.Ports {
		ports = append(ports, v1alpha1.PortSpec{Port: p.Port, Protocol: p.Protocol})
	}

	nar := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      narName,
			Namespace: caller.Namespace,
			Labels:    s.narLabels(caller),
		},
		Spec: v1alpha1.NetworkAccessRequestSpec{
			SourcePod: v1alpha1.SourcePodRef{
				Name:           caller.PodName,
				UID:            caller.PodUID,
				PodID:          caller.PodID,
				ServiceAccount: caller.ServiceAccount,
				SessionID:      caller.SessionID,
			},
			PolicyKind:      v1alpha1.PolicyKind(s.cfg.NetworkPolicyKind),
			ValidityMode:    v1alpha1.ValidityMode(s.cfg.ValidityMode),
			Justification:   strings.TrimSpace(input.Justification),
			DestinationType: destSpec.Type(),
			Destination:     destSpec,
			Ports:           ports,
		},
	}

	// Per PLAN.md §6.2, Stage 1 (FQDN capability check on NETWORK_POLICY_KIND=kubernetes)
	// MUST take precedence over Stage 2 syntax checks (including duration).
	if nar.Spec.Destination.FQDN != nil && s.cfg.NetworkPolicyKind == config.PolicyKindKubernetes {
		if valErr := s.validator.Validate(ctx, nar); valErr != nil {
			return s.recordAndReturnDeny(ctx, nar, reviewerCodeValidator, valErr.Error()), nil
		}
	}

	if destInputErr != nil {
		return s.recordAndReturnDeny(ctx, nar, reviewerCodeValidator, destInputErr.Error()), nil
	}

	parsedDur, durErr := validation.ParseDuration(input.Duration)
	if durErr != nil {
		return s.recordAndReturnDeny(ctx, nar, reviewerCodeValidator, durErr.Error()), nil
	}
	nar.Spec.RequestedDuration = parsedDur

	// 4. Deterministic pre-review validation pipeline (Stages 1-5).
	if valErr := s.validator.Validate(ctx, nar); valErr != nil {
		return s.recordAndReturnDeny(ctx, nar, reviewerCodeValidator, valErr.Error()), nil
	}

	// 5. Execute configured review mode.
	switch s.cfg.ReviewMode {
	case config.ReviewModeLLM:
		// Stage P10b item-level completeness (WP4; ADR 0014 §6; PLAN.md §§3.5,
		// 5.4): the server — never the model — derives the expected permission
		// item set from the VALIDATED NAR and enforces the assessment cap
		// BEFORE the reviewer call. An over-cap cross-product is a
		// deterministic static deny: never truncation (which could approve a
		// subset) and never ask-human (large cross-products must not become an
		// escalation-DoS vector). The reviewer boundary re-checks the cap
		// before its HTTP call, and AggregateDecision enforces it again for
		// item-mode decisions — defense in depth for any LLMReviewer
		// implementation behind the interface.
		if len(llm.BuildExpectedItems(nar)) > llm.MaxAssessedItems {
			s.logger.Warn("denying request: expected permission items exceed the reviewer assessment cap",
				slog.String("namespace", nar.Namespace),
				slog.String("request_name", nar.Name),
			)
			return s.recordAndReturnDeny(ctx, nar, reviewerLLM, llmItemsCapExceededDenyMessage), nil
		}

		decision := s.llmReviewer.Review(ctx, llm.ReviewInput{
			NAR:         nar.DeepCopy(),
			UserPrompt:  caller.UserPrompt,
			PromptTrust: caller.PromptTrust,
		})
		// Stage P10b item-level aggregation + prompt-trust routing at the
		// server decision point (WP4/WP1 server side; ADR 0014 §3/§6; PLAN.md
		// §§3.5, 5.4). A decision that engaged the item contract (non-nil
		// Items, including an empty slice) is aggregated deterministically
		// against the server-derived expected item set: exact item-set match
		// (missing, duplicate, extra, or mutated IDs => deny), any unsupported
		// item => deny, any uncertain item => ask-human, deny dominates, allow
		// only when the global action allows AND trust permits it (Missing
		// NEVER allows — a would-be allow converts to ask-human here; the
		// escalation layer then denies statically because Missing provenance
		// carries no prompt evidence to retain; Unverified allows only when
		// EVERY expected item is necessary_inference — explicit prompt-citation
		// support is coerced to uncertain). The aggregated outcome is mapped
		// server-side: ask-human -> the guarded runHumanReview path (escalation
		// availability + prompt-evidence guards deny statically before any NAR
		// creation), deny -> the terminal deny path, allow ->
		// routePromptTrustAllow + handleLLMAllow (exact validated NAR, TTL
		// clamp, PolicyApplied). Trust normalization matches the Review
		// boundary exactly (llm.EffectivePromptTrust), so the production
		// reviewer's own aggregation — same expected set, same normalization —
		// is idempotent under this re-aggregation and can never change its
		// outcome.
		//
		// A decision WITHOUT an items array keeps the reviewer boundary's
		// documented strict global-decision semantics: the wire schema requires
		// the items array and the legacy two-key shape is accepted only so
		// un-upgraded endpoints keep working (reviewer fallback decisions never
		// carry items). The allow branch still passes routePromptTrustAllow
		// (Missing provenance never allows), and the escalation guards still
		// apply, so no item-less path can bypass the trust rules that apply to
		// it. One unsupported destination therefore denies the whole request:
		// aggregation resolves every item before any outcome is applied, so no
		// atomic partial-allow path exists.
		if decision.Items != nil {
			decision = llm.AggregateDecision(
				llm.BuildExpectedItems(nar),
				decision,
				llm.EffectivePromptTrust(caller.PromptTrust, caller.UserPrompt),
			)
		}
		switch decision.Action {
		case llm.ActionAllow:
			// Global prompt-provenance trust routing (ADR 0014 §3; PLAN.md §5.1
			// WP1): for item-less (legacy) decisions only Missing provenance can
			// veto an allow at this level; item-mode decisions have already had
			// the full trust rules applied by the aggregation above.
			if converted := s.routePromptTrustAllow(ctx, req, nar, caller); converted != nil {
				return converted, nil
			}
			return s.handleLLMAllow(ctx, nar, decision.Justification), nil
		case llm.ActionDeny:
			return s.recordAndReturnDeny(ctx, nar, reviewerLLM, decision.Justification), nil
		case llm.ActionAskHuman:
			return s.runHumanReview(ctx, req, nar, caller.UserPrompt, decision.Justification), nil
		default:
			return s.recordAndReturnDeny(ctx, nar, reviewerLLM, "request denied: unrecognized reviewer decision"), nil
		}

	case config.ReviewModeAlert:
		return s.runHumanReview(ctx, req, nar, caller.UserPrompt, ""), nil

	default:
		return s.recordAndReturnDeny(ctx, nar, reviewerCodeValidator, "request denied: unsupported review mode"), nil
	}
}

// routePromptTrustAllow applies the deterministic server-side prompt-provenance
// trust rules to a would-be automatic allow (ADR 0014 §3; PLAN.md §5.1 WP1).
// It returns nil when the allow stands, or the converted terminal result:
//
//   - Missing provenance is NEVER allowed. The would-be allow converts to
//     human escalation: with no functioning notifier the request is denied
//     statically; with escalation available the conversion routes through
//     runHumanReview's existing fail-closed guards, which deny statically
//     because Missing provenance carries no prompt evidence to retain — a
//     Missing-trust request can never become an Approved NAR nor an
//     evidence-less PendingReview.
//   - Unverified provenance keeps automatic-allow semantics for item-less
//     (legacy) decisions at this level; the required item-level coercion
//     (allow only if every expected item is necessary_inference; explicit
//     prompt-citation support coerced to uncertain) is applied by the
//     Stage P10b item-mode aggregation upstream of this routing point
//     (llm.AggregateDecision), so an item-mode allow reaching here already
//     satisfied the Unverified support rules.
//   - Verified provenance is reserved for a future trusted-witness
//     architecture; no current-topology path produces it (attestation records
//     claiming it fail closed at resolution, see internal/identity).
//
// The LLM error-fallback path needs no conversion here:
// cfg.EffectiveLLMErrorFallback() can only yield ask-human or deny, never
// allow, so a fallback decision never reaches this function's allow branch.
func (s *Server) routePromptTrustAllow(
	ctx context.Context,
	req *mcp.CallToolRequest,
	nar *v1alpha1.NetworkAccessRequest,
	caller *identity.VerifiedCaller,
) *mcp.CallToolResult {
	// Defense in depth: normalize through the SAME llm.EffectivePromptTrust
	// boundary the item-mode aggregation above uses, so an unstamped
	// (zero-value) trust level presents as Unverified when prompt evidence was
	// delivered and as Missing otherwise. Production resolvers always stamp
	// trust, so this never changes behavior for stamped callers.
	if llm.EffectivePromptTrust(caller.PromptTrust, caller.UserPrompt) != attest.PromptTrustMissing {
		return nil
	}

	s.logger.Warn("converting would-be allow: missing prompt provenance",
		slog.String("namespace", nar.Namespace),
		slog.String("request_name", nar.Name),
	)

	if !s.humanEscalationAvailable {
		// Fail closed: a Missing-trust allow without a reachable human is a
		// static deny, never an Approved NAR.
		return s.recordAndReturnDeny(ctx, nar, reviewerLLM, missingPromptProvenanceDenyMessage)
	}

	// Escalate through the existing guarded path. Missing provenance carries no
	// prompt evidence, so runHumanReview's guards deny statically instead of
	// creating an evidence-less PendingReview.
	return s.runHumanReview(ctx, req, nar, caller.UserPrompt, missingPromptProvenanceEscalationReason)
}

func (s *Server) handleLLMAllow(ctx context.Context, nar *v1alpha1.NetworkAccessRequest, justification string) *mcp.CallToolResult {
	grantedAt := s.now().UTC()
	expiresAt := computeExpiresAt(s.cfg, nar, grantedAt)
	grantedMeta := metav1.NewTime(grantedAt)
	expiresMeta := metav1.NewTime(expiresAt)

	nar.Status = v1alpha1.NetworkAccessRequestStatus{}
	if err := s.k8sClient.Create(ctx, nar); err != nil {
		s.logger.Error("failed to create approved NetworkAccessRequest",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("error", err.Error()),
		)
		return toolErrorResult("failed to record network access request")
	}

	nar.Status.Phase = v1alpha1.PhaseApproved
	nar.Status.Reviewer = reviewerLLM
	nar.Status.DecisionReason = justification
	nar.Status.GrantedAt = &grantedMeta
	nar.Status.ExpiresAt = &expiresMeta
	if err := s.k8sClient.Status().Update(ctx, nar); err != nil {
		s.logger.Error("failed to commit LLM approval status",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("error", err.Error()),
		)
		s.deleteLeakedNAR(nar)
		return toolErrorResult("failed to commit approved network access status")
	}

	waitCtx, cancel := context.WithTimeout(ctx, s.policyApplyTimeout)
	defer cancel()

	finalNAR, err := s.watcher.WaitForChange(waitCtx, client.ObjectKeyFromObject(nar), isReadyOrTerminal)
	if err != nil {
		s.logger.Warn("failed waiting for network policy enforcement after LLM approval",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("error", err.Error()),
		)
		return toolErrorResult("timed out waiting for network policy enforcement")
	}

	return s.buildDecisionToolResult(finalNAR)
}

func (s *Server) runHumanReview(
	ctx context.Context,
	req *mcp.CallToolRequest,
	nar *v1alpha1.NetworkAccessRequest,
	userPrompt string,
	llmEscalationReason string,
) *mcp.CallToolResult {
	// FAIL CLOSED: ask-human that cannot reach a human is NEVER a PendingReview
	// (PLAN.md 3.6 item 7 / ADR 0014 §4): when the composition root did not
	// construct a human notification provider, deny statically BEFORE any NAR
	// creation. This covers both the ordinary LLM ActionAskHuman path and the
	// LLM_ERROR_FALLBACK=ask-human path; no PendingReview, no prompt in the
	// result. (WireManager already rejects both review modes without a notifier
	// at startup; this guard is the runtime fail-closed backstop.)
	if !s.humanEscalationAvailable {
		s.logger.Warn("denying human review: human escalation unavailable",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
		)
		return denyToolResult(nar, humanEscalationUnavailableMessage)
	}

	// FAIL CLOSED: a human review without prompt evidence must NEVER become a
	// PendingReview (PLAN.md 3.7 / ADR 0014 §5): deny statically BEFORE any
	// NAR creation — no evidence-less human review can exist.
	if userPrompt == "" {
		s.logger.Warn("denying human review without prompt evidence",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
		)
		return toolErrorResult(humanReviewPromptEvidenceRequiredMessage)
	}

	// RACE-FREE ORDERING:
	// 1) Create CR with empty Status.Phase so leader reconciler does NOT fetch
	//    user_prompt before nar.UID is assigned and stored in RAM.
	nar.Status = v1alpha1.NetworkAccessRequestStatus{}
	if err := s.k8sClient.Create(ctx, nar); err != nil {
		s.logger.Error("failed to create NetworkAccessRequest for human review",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("error", err.Error()),
		)
		return toolErrorResult("failed to create network access request")
	}

	// 2) Store verified user_prompt purely in RAM keyed by nar.UID, with
	//    single-fire sync.Once cleanup so local + peer RAM is wiped exactly once
	//    regardless of completion, error, cancellation, or timeout.
	var cleanupOnce sync.Once
	cleanupPromptOnce := func() {
		cleanupOnce.Do(func() {
			s.cleanupPrompt(nar.UID)
		})
	}
	if nar.UID != "" {
		// FAIL CLOSED: if the prompt cannot be staged in RAM (typed capacity
		// error after purge-then-fail, or invalid input), cleanly remove the
		// untransitioned empty-phase NAR and deny statically. Never reach the
		// PendingReview transition without the prompt evidence in RAM.
		if err := s.promptStore.Put(nar.UID, userPrompt, s.cfg.ReviewTimeout+time.Minute); err != nil {
			s.logger.Error("failed to stage user prompt for human review",
				slog.String("namespace", nar.Namespace),
				slog.String("request_name", nar.Name),
				slog.String("error", err.Error()),
			)
			s.deleteLeakedNAR(nar)
			return toolErrorResult(humanReviewPromptStageFailedMessage)
		}
		defer cleanupPromptOnce()
	}

	// 3) Transition CR status to PhasePendingReview so the leader reconciler
	//    dispatches alerts and fetches user_prompt reliably from RAM/peer.
	nar.Status.Phase = v1alpha1.PhasePendingReview
	nar.Status.LLMEscalationReason = llmEscalationReason
	if err := s.k8sClient.Status().Update(ctx, nar); err != nil {
		s.logger.Error("failed to transition NetworkAccessRequest to PendingReview",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("error", err.Error()),
		)
		s.deleteLeakedNAR(nar)
		return toolErrorResult("failed to enqueue network access request for review")
	}

	waitTimeout := s.cfg.ReviewTimeout + humanReviewWaitGrace
	waitCtx, cancelWait := context.WithTimeout(ctx, waitTimeout)

	var progressWG sync.WaitGroup
	if req != nil && req.Session != nil {
		if token := req.Params.GetProgressToken(); token != nil {
			progressWG.Add(1)
			go func() {
				defer progressWG.Done()
				ticker := time.NewTicker(s.progressInterval)
				defer ticker.Stop()
				var step float64
				for {
					select {
					case <-waitCtx.Done():
						return
					case <-ticker.C:
						step++
						_ = req.Session.NotifyProgress(waitCtx, &mcp.ProgressNotificationParams{
							ProgressToken: token,
							Progress:      step,
							Message:       "waiting for network access review decision",
						})
					}
				}
			}()
		}
	}

	finalNAR, err := s.watcher.WaitForChange(waitCtx, client.ObjectKeyFromObject(nar), isReadyOrTerminal)
	cancelWait()
	progressWG.Wait()

	// Immediately wipe prompt from local + peer RAM before returning the response.
	cleanupPromptOnce()

	if err != nil {
		s.logger.Warn("human review wait ended without decision",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("error", err.Error()),
		)
		return toolErrorResult("network access review did not complete before timeout or cancellation")
	}

	return s.buildDecisionToolResult(finalNAR)
}

func (s *Server) cleanupPrompt(narUID types.UID) {
	if narUID == "" {
		return
	}
	s.promptStore.Delete(narUID)
	if s.promptCleaner != nil {
		// Use a fresh bounded context so peer RAM cleanup succeeds even when
		// the originating HTTP request context was canceled.
		cleanCtx, cancel := context.WithTimeout(context.Background(), promptCleanupTimeout)
		defer cancel()
		s.promptCleaner.DeletePromptAll(cleanCtx, narUID)
	}
}

func (s *Server) deleteLeakedNAR(nar *v1alpha1.NetworkAccessRequest) {
	if nar == nil || nar.Name == "" || nar.Namespace == "" {
		return
	}
	delCtx, cancel := context.WithTimeout(context.Background(), orphanDeleteTimeout)
	defer cancel()
	if err := s.k8sClient.Delete(delCtx, nar); err != nil && !apierrors.IsNotFound(err) {
		s.logger.Warn("failed to delete empty-phase NetworkAccessRequest after status update error",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("error", err.Error()),
		)
	}
}

func (s *Server) recordAndReturnDeny(
	ctx context.Context,
	nar *v1alpha1.NetworkAccessRequest,
	reviewer string,
	reason string,
) *mcp.CallToolResult {
	now := metav1.NewTime(s.now().UTC())
	nar.Status = v1alpha1.NetworkAccessRequestStatus{}
	if err := s.k8sClient.Create(ctx, nar); err != nil {
		s.logger.Warn("failed to persist denied NetworkAccessRequest CR",
			slog.String("namespace", nar.Namespace),
			slog.String("request_name", nar.Name),
			slog.String("reviewer", reviewer),
			slog.String("error", err.Error()),
		)
	} else {
		nar.Status.Phase = v1alpha1.PhaseDenied
		nar.Status.Reviewer = reviewer
		nar.Status.DecisionReason = reason
		nar.Status.TerminatedAt = &now
		if err := s.k8sClient.Status().Update(ctx, nar); err != nil {
			s.logger.Warn("failed to update denied NetworkAccessRequest status",
				slog.String("namespace", nar.Namespace),
				slog.String("request_name", nar.Name),
				slog.String("reviewer", reviewer),
				slog.String("error", err.Error()),
			)
			s.deleteLeakedNAR(nar)
		}
	}

	return denyToolResult(nar, reason)
}

// denyToolResult builds the static terminal-deny tool result shared by the
// LLM/code deny path (recordAndReturnDeny) and the escalation-unavailable
// guard. The justification must always be a static, non-sensitive string.
func denyToolResult(nar *v1alpha1.NetworkAccessRequest, reason string) *mcp.CallToolResult {
	return toolJSONResult(RequestNetworkAccessResult{
		RequestID:     nar.Name,
		Action:        "deny",
		Justification: reason,
		ValidityMode:  nar.Spec.ValidityMode,
	})
}

func (s *Server) buildDecisionToolResult(nar *v1alpha1.NetworkAccessRequest) *mcp.CallToolResult {
	if nar == nil {
		return toolErrorResult("network access request state unavailable")
	}
	if nar.Status.Phase == v1alpha1.PhaseApproved && nar.Status.PolicyApplied {
		var exp *time.Time
		if nar.Status.ExpiresAt != nil && !nar.Status.ExpiresAt.IsZero() {
			t := nar.Status.ExpiresAt.UTC()
			exp = &t
		}
		reason := nar.Status.DecisionReason
		if reason == "" {
			reason = "Approved."
		}
		return toolJSONResult(RequestNetworkAccessResult{
			RequestID:     nar.Name,
			Action:        "allow",
			Justification: reason,
			ValidityMode:  nar.Spec.ValidityMode,
			ExpiresAt:     exp,
		})
	}

	reason := nar.Status.DecisionReason
	if reason == "" {
		if nar.Status.TerminationReason != "" {
			reason = fmt.Sprintf("request terminated (%s)", nar.Status.TerminationReason)
		} else {
			reason = "request denied"
		}
	}
	return toolJSONResult(RequestNetworkAccessResult{
		RequestID:     nar.Name,
		Action:        "deny",
		Justification: reason,
		ValidityMode:  nar.Spec.ValidityMode,
	})
}

func (s *Server) handleListActiveNetworkAccess(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	caller, err := s.resolveCaller(ctx, attest.ToolListActiveNetworkAccess, req.Params.Arguments)
	if err != nil {
		return toolErrorResult(err.Error()), nil
	}
	if _, err := decodeStrictJSONObject[listActiveInput](req.Params.Arguments, true, validateExactKeysFunc(listActiveAllowedKeys)); err != nil {
		return toolErrorResult("invalid arguments: malformed JSON or unknown field"), nil
	}

	var list v1alpha1.NetworkAccessRequestList
	if err := s.k8sClient.List(ctx, &list, client.InNamespace(caller.Namespace)); err != nil {
		s.logger.Error("failed to list active NetworkAccessRequests",
			slog.String("namespace", caller.Namespace),
			slog.String("error", err.Error()),
		)
		return toolErrorResult("failed to list active network access grants"), nil
	}

	matched := make([]timedItem[ActiveGrantItem], 0)
	for i := range list.Items {
		nar := &list.Items[i]
		if nar.Namespace != caller.Namespace || nar.Spec.SourcePod.UID != caller.PodUID {
			continue
		}
		if nar.Status.Phase != v1alpha1.PhaseApproved || !nar.Status.PolicyApplied {
			continue
		}
		var grantedAt, expiresAt *time.Time
		var sortTS time.Time
		if nar.Status.GrantedAt != nil && !nar.Status.GrantedAt.IsZero() {
			t := nar.Status.GrantedAt.UTC()
			grantedAt = &t
			sortTS = t
		} else if !nar.CreationTimestamp.IsZero() {
			sortTS = nar.CreationTimestamp.UTC()
		}
		if nar.Status.ExpiresAt != nil && !nar.Status.ExpiresAt.IsZero() {
			t := nar.Status.ExpiresAt.UTC()
			expiresAt = &t
		}
		matched = append(matched, timedItem[ActiveGrantItem]{
			ts:   sortTS,
			name: nar.Name,
			item: ActiveGrantItem{
				RequestID:     nar.Name,
				Destination:   nar.Spec.Destination,
				Ports:         slices.Clone(nar.Spec.Ports),
				ValidityMode:  nar.Spec.ValidityMode,
				SessionID:     nar.Spec.SourcePod.SessionID,
				GrantedAt:     grantedAt,
				ExpiresAt:     expiresAt,
				Justification: nar.Spec.Justification,
			},
		})
	}

	return toolJSONResult(ListActiveResult{Grants: sortAndTakeNewest(matched, 0)}), nil
}

func (s *Server) handleListDeniedNetworkAccess(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	caller, err := s.resolveCaller(ctx, attest.ToolListDeniedNetworkAccess, req.Params.Arguments)
	if err != nil {
		return toolErrorResult(err.Error()), nil
	}
	input, err := decodeStrictJSONObject[listBoundedInput](req.Params.Arguments, true, validateExactKeysFunc(listBoundedAllowedKeys))
	if err != nil {
		return toolErrorResult("invalid arguments: malformed JSON or unknown field"), nil
	}
	limit, err := resolveListLimit(input.Limit)
	if err != nil {
		return toolErrorResult(err.Error()), nil
	}

	var list v1alpha1.NetworkAccessRequestList
	if err := s.k8sClient.List(ctx, &list, client.InNamespace(caller.Namespace)); err != nil {
		s.logger.Error("failed to list denied NetworkAccessRequests",
			slog.String("namespace", caller.Namespace),
			slog.String("error", err.Error()),
		)
		return toolErrorResult("failed to list denied network access requests"), nil
	}

	now := s.now().UTC()
	cutoff := now.Add(-s.cfg.AuditRetention)

	matched := make([]timedItem[DeniedGrantItem], 0)
	for i := range list.Items {
		nar := &list.Items[i]
		if nar.Namespace != caller.Namespace || nar.Spec.SourcePod.UID != caller.PodUID {
			continue
		}
		if nar.Status.Phase != v1alpha1.PhaseDenied {
			continue
		}
		deniedAt := effectiveDeniedTime(nar)
		if !deniedAt.IsZero() && deniedAt.Before(cutoff) {
			continue
		}
		var deniedAtPtr *time.Time
		if !deniedAt.IsZero() {
			t := deniedAt
			deniedAtPtr = &t
		}
		matched = append(matched, timedItem[DeniedGrantItem]{
			ts:   deniedAt,
			name: nar.Name,
			item: DeniedGrantItem{
				RequestID:           nar.Name,
				Destination:         nar.Spec.Destination,
				Ports:               slices.Clone(nar.Spec.Ports),
				DeniedAt:            deniedAtPtr,
				ReviewerSource:      nar.Status.Reviewer,
				DenialJustification: nar.Status.DecisionReason,
			},
		})
	}

	return toolJSONResult(ListDeniedResult{Denied: sortAndTakeNewest(matched, limit)}), nil
}

func (s *Server) handleListExpiredNetworkAccess(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	caller, err := s.resolveCaller(ctx, attest.ToolListExpiredNetworkAccess, req.Params.Arguments)
	if err != nil {
		return toolErrorResult(err.Error()), nil
	}
	input, err := decodeStrictJSONObject[listBoundedInput](req.Params.Arguments, true, validateExactKeysFunc(listBoundedAllowedKeys))
	if err != nil {
		return toolErrorResult("invalid arguments: malformed JSON or unknown field"), nil
	}
	limit, err := resolveListLimit(input.Limit)
	if err != nil {
		return toolErrorResult(err.Error()), nil
	}

	var list v1alpha1.NetworkAccessRequestList
	if err := s.k8sClient.List(ctx, &list, client.InNamespace(caller.Namespace)); err != nil {
		s.logger.Error("failed to list expired NetworkAccessRequests",
			slog.String("namespace", caller.Namespace),
			slog.String("error", err.Error()),
		)
		return toolErrorResult("failed to list expired network access grants"), nil
	}

	now := s.now().UTC()
	cutoff := now.Add(-s.cfg.AuditRetention)

	matched := make([]timedItem[ExpiredGrantItem], 0)
	for i := range list.Items {
		nar := &list.Items[i]
		if nar.Namespace != caller.Namespace || nar.Spec.SourcePod.UID != caller.PodUID {
			continue
		}
		if nar.Status.Phase != v1alpha1.PhaseExpired && nar.Status.Phase != v1alpha1.PhaseRevoked {
			continue
		}
		expiredAt := effectiveExpiredTime(nar)
		if !expiredAt.IsZero() && expiredAt.Before(cutoff) {
			continue
		}
		var expiredAtPtr *time.Time
		if !expiredAt.IsZero() {
			t := expiredAt
			expiredAtPtr = &t
		}
		matched = append(matched, timedItem[ExpiredGrantItem]{
			ts:   expiredAt,
			name: nar.Name,
			item: ExpiredGrantItem{
				RequestID:         nar.Name,
				Destination:       nar.Spec.Destination,
				Ports:             slices.Clone(nar.Spec.Ports),
				ExpiredAt:         expiredAtPtr,
				TerminationReason: nar.Status.TerminationReason,
			},
		})
	}

	return toolJSONResult(ListExpiredResult{Expired: sortAndTakeNewest(matched, limit)}), nil
}

func (s *Server) handleRevokeNetworkAccess(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	caller, err := s.resolveCaller(ctx, attest.ToolRevokeNetworkAccess, req.Params.Arguments)
	if err != nil {
		return toolErrorResult(err.Error()), nil
	}
	input, err := decodeStrictJSONObject[revokeInput](req.Params.Arguments, false, validateExactKeysFunc(revokeAllowedKeys))
	if err != nil {
		return toolErrorResult("invalid arguments: malformed JSON or unknown field"), nil
	}

	reqID := strings.TrimSpace(input.RequestID)
	if reqID == "" || reqID != input.RequestID || len(k8svalidation.IsDNS1123Subdomain(reqID)) > 0 {
		return toolErrorResult("invalid request_id: must be a valid DNS-1123 resource name"), nil
	}

	revokedNAR, err := s.revoker.RevokeRequest(ctx, caller.Namespace, caller.PodUID, reqID, v1alpha1.TerminationReasonAgentRevoked)
	if err != nil {
		s.logger.Warn("revoke_network_access failed",
			slog.String("namespace", caller.Namespace),
			slog.String("pod_uid", string(caller.PodUID)),
			slog.String("request_id", reqID),
			slog.String("error", err.Error()),
		)
		return toolErrorResult("failed to revoke network access request"), nil
	}
	// Defense-in-depth cross-pod assertion on returned CR.
	if revokedNAR != nil && (revokedNAR.Namespace != caller.Namespace || revokedNAR.Spec.SourcePod.UID != caller.PodUID) {
		return toolErrorResult("failed to revoke network access request"), nil
	}

	return toolJSONResult(RevokeNetworkAccessResult{
		RequestID: reqID,
		Revoked:   true,
	}), nil
}

type timedItem[T any] struct {
	ts   time.Time
	name string
	item T
}

func sortAndTakeNewest[T any](items []timedItem[T], limit int) []T {
	slices.SortFunc(items, func(a, b timedItem[T]) int {
		if a.ts.After(b.ts) {
			return -1
		}
		if a.ts.Before(b.ts) {
			return 1
		}
		return strings.Compare(b.name, a.name)
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	out := make([]T, 0, len(items))
	for _, entry := range items {
		out = append(out, entry.item)
	}
	return out
}

func (s *Server) narLabels(caller *identity.VerifiedCaller) map[string]string {
	lbls := config.ManagedByLabels()
	if len(k8svalidation.IsValidLabelValue(caller.PodID)) == 0 {
		lbls[s.cfg.LabelKey(config.LabelPodIDSuffix)] = caller.PodID
	}
	if uidStr := string(caller.PodUID); uidStr != "" && len(k8svalidation.IsValidLabelValue(uidStr)) == 0 {
		lbls[s.cfg.LabelKey(config.LabelSourcePodUIDSuffix)] = uidStr
	}
	return lbls
}

func isReadyOrTerminal(nar *v1alpha1.NetworkAccessRequest) bool {
	if nar == nil {
		return false
	}
	return (nar.Status.Phase == v1alpha1.PhaseApproved && nar.Status.PolicyApplied) || nar.Status.Phase.IsTerminal()
}

func computeExpiresAt(cfg *config.Config, nar *v1alpha1.NetworkAccessRequest, grantedAt time.Time) time.Time {
	maxTTL := cfg.MaxGrantTTL
	switch nar.Spec.ValidityMode {
	case v1alpha1.ValidityModeTurn, v1alpha1.ValidityModeSession:
		return grantedAt.Add(maxTTL)
	default:
		ttl := cfg.DefaultGrantTTL
		if nar.Spec.RequestedDuration != nil && nar.Spec.RequestedDuration.Duration > 0 {
			ttl = nar.Spec.RequestedDuration.Duration
		}
		if ttl <= 0 || ttl > maxTTL {
			ttl = maxTTL
		}
		return grantedAt.Add(ttl)
	}
}

func convertDestinationInput(in *destinationInput) (v1alpha1.DestinationSpec, error) {
	if in == nil {
		return v1alpha1.DestinationSpec{}, errors.New("invalid request: destination is required")
	}
	spec := v1alpha1.DestinationSpec{
		FQDN: in.FQDN,
		CIDR: in.CIDR,
	}
	if in.Pod != nil {
		targets := make([]v1alpha1.PodTarget, 0, len(in.Pod.Targets))
		for i, t := range in.Pod.Targets {
			if t.PodSelector == nil || t.NamespaceSelector == nil {
				return v1alpha1.DestinationSpec{}, fmt.Errorf("invalid request: destination.pod.targets[%d] requires both podSelector and namespaceSelector", i)
			}
			targets = append(targets, v1alpha1.PodTarget{
				PodSelector:       *t.PodSelector,
				NamespaceSelector: *t.NamespaceSelector,
			})
		}
		spec.Pod = &v1alpha1.PodDestination{Targets: targets}
	}
	return spec, nil
}

func resolveListLimit(raw *int) (int, error) {
	if raw == nil {
		return DefaultListLimit, nil
	}
	if *raw < 1 || *raw > MaxListLimit {
		return 0, fmt.Errorf("invalid limit: must be between 1 and %d", MaxListLimit)
	}
	return *raw, nil
}

func effectiveDeniedTime(nar *v1alpha1.NetworkAccessRequest) time.Time {
	if nar.Status.TerminatedAt != nil && !nar.Status.TerminatedAt.IsZero() {
		return nar.Status.TerminatedAt.UTC()
	}
	if !nar.CreationTimestamp.IsZero() {
		return nar.CreationTimestamp.UTC()
	}
	return time.Time{}
}

func effectiveExpiredTime(nar *v1alpha1.NetworkAccessRequest) time.Time {
	if nar.Status.TerminatedAt != nil && !nar.Status.TerminatedAt.IsZero() {
		return nar.Status.TerminatedAt.UTC()
	}
	if nar.Status.ExpiresAt != nil && !nar.Status.ExpiresAt.IsZero() {
		return nar.Status.ExpiresAt.UTC()
	}
	if !nar.CreationTimestamp.IsZero() {
		return nar.CreationTimestamp.UTC()
	}
	return time.Time{}
}

func newNARName(now time.Time) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("nar-%s-%s", now.UTC().Format("20060102150405"), hex.EncodeToString(buf[:])), nil
}

func toolJSONResult(v any) *mcp.CallToolResult {
	b, err := json.Marshal(v)
	if err != nil {
		return toolErrorResult("failed to serialize tool response")
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(b)},
		},
	}
}

func toolErrorResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: msg},
		},
		IsError: true,
	}
}
