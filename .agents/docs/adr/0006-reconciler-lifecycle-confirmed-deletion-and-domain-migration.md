# ADR 0006: Reconciler Lifecycle, Confirmed Deletion Gating & Domain Migration Readiness

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §§1.2, 5, 7, [`REVIEWER-W3A.md`](../REVIEWER-W3A.md), [`ADR 0004`](./0004-multi-backend-policy-rendering-and-deterministic-validation.md)

## Context

In a JIT egress controller, **revocation guarantees are as security-critical as initial approval**. Grants can end via TTL expiry, harness `turn-end` / `session-end` hooks, explicit MCP `revoke_network_access`, source Pod termination, or manual `kubectl delete nar`. Four failure modes must be prevented:

1. **Premature `PolicyApplied=false` or `AUDIT_RETENTION` CR deletion:** If an asynchronous `Delete` leaves a child policy enforced (e.g., finalizer-held or API lag), deleting the parent CR orphans an active egress rule permanently.
2. **Alert dispatch vs. token commitment race:** Sending signed review links before committing `status.callbackTokenHash` causes instant operator clicks to return `403`, while failing to retry benign `Conflict` errors when recording `NotifiedAt` rotates the token and sends duplicate alerts.
3. **Sibling session interference & cross-pod revocation:** Multi-container or multi-session pods must be able to end Session 1 without tearing down Session 2's active egress, and Pod B must never list or revoke Pod A's grants.
4. **Future domain migration (`karinokagi.jjgadgets.tech` → future domain):** Hardcoding label prefixes across reconcilers and sweepers would strand previously managed policies during a domain rename.

## Decision

1. **Three Validity Modes Bounded by a Hard Ceiling (`internal/controller/`, `internal/mcpserver/`):**
   - `VALIDITY_MODE=ttl | turn | session`. Every approved grant receives a hard `status.expiresAt = grantedAt + effectiveTTL`, where `effectiveTTL = min(requestedDuration ?? DEFAULT_GRANT_TTL, MAX_GRANT_TTL)` in `ttl` mode and `effectiveTTL = MAX_GRANT_TTL` as a crash-safety ceiling in `turn` / `session` modes.
   - `LifecycleManager.RevokeSession` revokes **only** grants matching `(Namespace, SourcePod.UID, SessionID, ValidityMode)`, preserving sibling sessions/containers in the same Pod. `LifecycleManager.RevokeRequest` strictly enforces `Namespace + SourcePod.UID` ownership (`ErrForbidden` on cross-pod attempts) and rejects surrounding whitespace fail-closed.

2. **Confirmed Child-Policy `NotFound` Gating (`internal/controller/reconciler.go`, `interfaces.go`):**
   - All terminal transitions (expiry, pod death, `PolicyKind` mismatch, unknown phase, timeout, manual revoke) route through `transitionToTerminalAndCleanup` + DRY `deleteChildPolicyOnce`.
   - The reconciler commits the terminal `Phase` (`Expired`/`Revoked`/`Denied`) **first** (so no concurrent reconcile can re-apply the policy), executes `Delete` followed by an immediate `Get`, and **only** clears `PolicyApplied = false` and permits `AUDIT_RETENTION` CR deletion once `NotFound` is confirmed (requeuing on `deleteConfirmPollInterval` while a child policy still exists).
   - `reconcileApproved` verifies full source-pod liveness & identity binding (`DeletionTimestamp == nil`, `UID == expectedUID`, `Phase == corev1.PodRunning`, `enrolled == "true"`, `pod-id == expectedPodID`) so `PodUnknown` or tampered CRs immediately revoke egress.
   - Policy updates use wire-JSON comparison (`syncPolicyObject`) so double-reconcile of Cilium objects with unexported fields is a true zero-write no-op.

3. **Race-Free Human Alert Dispatch & Prompt Staging:**
   - In `mcpserver.Server.runHumanReview`, the CR is created with empty `Status.Phase` first, `user_prompt` is stored in `PromptStore` keyed by `nar.UID` (with a `sync.Once` cleanup `defer`), and **then** `Status().Update` sets `PhasePendingReview`—guaranteeing the leader reconciler never races ahead of RAM staging. If the post-`Create` `Status().Update` fails, bounded `deleteLeakedNAR` cleans up the empty-phase CR.
   - In `NARReconciler.reconcilePendingReview`, `status.callbackTokenHash` is committed via optimistic-concurrency `Status().Update` **before** calling `Notifier.NotifyAll`. After `NotifyAll` succeeds, `NotifiedAt` is persisted inside a bounded `Conflict`-retry loop so benign ResourceVersion conflicts never rotate the token or duplicate alerts. `sanitizeNotifyError` scrubs `rawToken` and signed `reviewCardURL` before returning any error to `controller-runtime`.

4. **Strict JSON Anti-Smuggling on MCP & Lifecycle Endpoints (`internal/mcpserver/strict_json.go`, `lifecycle.go`):**
   - Mirrors Admission's anti-smuggling rigor: rejects UTF-8 errors, nesting depth `> 64`, duplicate exact keys, trailing tokens, and case-folded structural keys across all 5 unprefixed MCP tools and `/api/v1/lifecycle/{turn-end,session-end}` (eliminating parser differentials like `_ATTESTATION_ID` against case-sensitive JCS hooks).

5. **Domain Migration Readiness (`internal/config/domain.go`, `internal/controller/sweeper.go`):**
   - Centralizes `DOMAIN_PREFIX` (`karinokagi.jjgadgets.tech`), `LEGACY_DOMAIN_PREFIXES`, and `ALLOWED_AUDIENCES` in `internal/config`.
   - Every managed policy carries domain-independent `app.kubernetes.io/managed-by: karinokagi`. Leader-elected `Sweeper` (which also catches unknown non-terminal phases immediately via `!Phase.IsTerminal()`) and `NARReconciler`'s NotFound orphan cleaner discover managed policies by `app.kubernetes.io/managed-by: karinokagi` and inspect request labels across `cfg.AllDomainLabelKeys(...)` (both primary and legacy prefixes), avoiding custom finalizers that could block cluster upgrades.
   - `NetworkAccessRequest` CRD carries no `userPrompt` field and no `rbac.authorization.k8s.io/aggregate-to-view`/`edit` labels, retaining terminal CRs in the source Pod's namespace until `terminatedAt + AUDIT_RETENTION` (default `24h`) for `list_denied_network_access`, `list_expired_network_access`, and `kubectl get nar`.

## Alternatives Considered

- **Custom Kubernetes finalizers on `NetworkAccessRequest`:** Risks stranding CRs during controller uninstall or domain migration; confirmed `NotFound` gating + `ownerReferences` + `Sweeper` orphan discovery achieves safe deletion without finalizer lock-in.
- **Deleting `NetworkAccessRequest` immediately on expiry/denial:** Destroys agent visibility via `list_denied_network_access` / `list_expired_network_access` and removes `kubectl get nar` audit history. Separating immediate child policy deletion from `AUDIT_RETENTION` CR GC gives both instant revocation and bounded auditability.

## Security & Operational Consequences

- **Positive:** Eliminates orphaned data-plane policies under finalizers or crashes; prevents duplicate chat alerts and broken operator links on RV conflicts; preserves sibling sessions in multi-session pods; enables smooth zero-downtime domain renames.
- **Trade-offs:** Terminal CRs persist in `etcd` for `AUDIT_RETENTION` (bounded by `Sweeper` GC, containing zero `user_prompt` data).

## Implementation References

- `api/v1alpha1/networkaccessrequest_types.go`, `internal/config/domain.go`
- `internal/controller/interfaces.go`, `internal/controller/reconciler.go`, `internal/controller/lifecycle.go`, `internal/controller/sweeper.go`
- `internal/mcpserver/interfaces.go`, `internal/mcpserver/schemas.go`, `internal/mcpserver/server.go`, `internal/mcpserver/lifecycle.go`, `internal/mcpserver/strict_json.go`
