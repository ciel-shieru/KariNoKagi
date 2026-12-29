# KariNoKagi — Implementation Progress Tracker

**Last Updated:** 2026-12-28. Wave 1 is complete. Wave 2 code is fully committed: 1 package approved, 3 packages committed as **[UNREVIEWED]** WIP awaiting Round 2 Carbon High review. Wave 3 is pending. All existing workers are paused for quota.  
**Source Plan:** [`PLAN.md`](./PLAN.md) (`karinokagi.jjgadgets.tech`, Go `1.27` via `mise.toml`)  
**Engineering & Security Notes:** [`PLAN-COMMENTS.md`](./PLAN-COMMENTS.md)  
**Per-Reviewer Criteria & Findings:** [`REVIEWER-FOUNDATION.md`](./REVIEWER-FOUNDATION.md) · [`REVIEWER-SEC.md`](./REVIEWER-SEC.md) · [`REVIEWER-CORE.md`](./REVIEWER-CORE.md)

> [!WARNING]
> Commits tagged `[UNREVIEWED]` (`3ae36ce`, `5ac1136`, `5c8837c`) are snapshots of uncommitted worker output, made so the working tree is clean while workers are paused. They have **not** received Carbon High Round 2 sign-off. Treat them as untrusted until the matching reviewer approves them.

---

## 1. Executive Summary

| Wave | Scope | Status | Reviewer(s) | Commits on Local `main` |
| :--- | :--- | :--- | :--- | :--- |
| **Wave 1** | `mise` toolchain, Go 1.27 module lock, `slog` redaction, config, NAR CRD, HA manifests, VAP CEL, 6 harness hooks, rootless `Dockerfile`, CI/CD | **Completed** | `reviewer-foundation`: approved | `7ce4a34`, `65f1029`, `475f85e` |
| **Wave 2** | Admission webhook + VAP CEL tests, identity/attestation/peer RAM (`:8444`), 3 policy backends + 5-stage validator, LLM + human review + 6 notifiers | **In Review / Fixing**. 1 of 4 approved; 3 committed [UNREVIEWED] | `reviewer-sec`, `reviewer-core` | `029d633` (approved); `3ae36ce`, `5ac1136`, `5c8837c` ([UNREVIEWED]) |
| **Wave 3** | NAR lifecycle reconciler & expiry sweeper, stateless Streamable-HTTP MCP server (5 tools), `cmd/karinokagi/main.go` wiring, live `kind` E2E suite | **Pending — Wave 3** | Planned (Carbon High) | — |

---

## 2. Local Git Commit Ledger (`main`, not pushed)

| Short SHA | Commit Subject | Owning Worker | Review Status |
| :--- | :--- | :--- | :--- |
| `a7bbc36` | `Initial commit` | repo bootstrap | — |
| `7ce4a34` | `build(mise): pin Go 1.27, CI, SBOM, signing, and E2E toolchain in mise.toml` | `mise-tooling` | **Approved** by `reviewer-foundation` (`#9`) |
| `65f1029` | `feat(deploy,ci): add HA manifests, VAP CEL guard, multi-harness hooks, Dockerfile, and CI/release workflows` | `manifests-ci` | **Approved** by `reviewer-foundation` (`#17`) |
| `475f85e` | `feat(foundation): add PLAN.md, Go 1.27 module lock, slog redaction, config, and NetworkAccessRequest CRD` | `foundation` | **Approved** by `reviewer-foundation` (`#19`) |
| `029d633` | `feat(identity,peer): implement TokenReview pod-id binding, hook attestation, and peer RAM lookup` | `identity-peer` | **Approved** by `reviewer-sec` (`#38`) |
| `4682fd4` | `docs(plan): initialize PLAN-PROGRESS.md and PLAN-COMMENTS.md` | `plan-docs` | Docs |
| `3ae36ce` | `wip(admission) [UNREVIEWED]: Pod mutating webhook, strict JSON anti-smuggling, and VAP CEL tests` | `admission` | **[UNREVIEWED]**. Round 1 fixes (`#41`) for `#32`; Round 2 by `reviewer-sec` pending |
| `5ac1136` | `wip(policy,validation) [UNREVIEWED]: multi-backend policy renderers and 5-stage validator` | `policy-validation` | **[UNREVIEWED]**. Round 1 fixes (`#42`) for `#36`; Round 2 by `reviewer-core` pending |
| `5c8837c` | `wip(review) [UNREVIEWED]: LLM reviewer, signed HTML review card, and 6 notification channels` | `review-engine` | **[UNREVIEWED]**. Initial implementation (`#28`) plus mid-fix edits for `#37`; never re-submitted |
| *(this update)* | `docs(plan,reviews): update plan progress/comments and add per-reviewer criteria and findings docs` | `plan-docs` | Docs |

---

## 3. Phased Roadmap Status (`PLAN.md` §12)

| Phase | `PLAN.md` §12 Deliverable | Status | Owner(s) | Reviewer Sign-Off | Commit SHA(s) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 1** | Module bootstrap (Go 1.27), `mise.toml`, `slog` JSON redaction, env + `pflag` config, `api/v1alpha1` NAR CRD | **Completed** | `mise-tooling`, `foundation` | `reviewer-foundation`: approved | `7ce4a34`, `475f85e` |
| **Phase 2** | 4-layer admission (`/mutate-pod` + VAP CEL tests) and caller identity / out-of-band attestation / `:8444` peer RAM | **In Review / Fixing**. Identity/peer completed; admission [UNREVIEWED] | `admission`, `identity-peer` | `reviewer-sec`: `identity-peer` approved (`#38`); `admission` Round 2 pending | `029d633`, `3ae36ce` [UNREVIEWED] |
| **Phase 3** | 3 policy backends (`kubernetes`, `cilium`, `kube-network-policies`) and 5-stage deterministic pre-review validator | **In Review / Fixing**. [UNREVIEWED] | `policy-validation` | `reviewer-core`: Round 2 pending | `5ac1136` [UNREVIEWED] |
| **Phase 4** | Leader-elected NAR reconciler, TTL/turn/session/pod-delete revocation, `REVIEW_TIMEOUT`, `AUDIT_RETENTION` GC | **Pending — Wave 3** | Wave 3 (TBD) | Pending | — |
| **Phase 5** | LLM auto-reviewer (Chat Completions & Responses API), signed HTML review card + callbacks, 6 notification providers | **In Review / Fixing**. Fixes in progress, [UNREVIEWED] | `review-engine` | `reviewer-core`: author must finish and re-submit `#37` fixes | `5c8837c` [UNREVIEWED] |
| **Phase 6** | Stateless Streamable-HTTP MCP server (5 tools + dynamic `MAX_GRANT_TTL` schema), multi-replica watch wakeup, 6 harness hooks | **Partial**. Hooks completed; MCP server pending (Wave 3) | `manifests-ci` (hooks), Wave 3 (MCP) | `reviewer-foundation`: hooks approved (`#17`) | `65f1029` (hooks) |
| **Phase 7** | HA manifests, rootless digest-pinned `Dockerfile`, SHA-pinned CI/CD, full unit + E2E verification | **Partial**. Manifests/Dockerfile/CI completed; `cmd/karinokagi` & E2E pending (Wave 3) | `manifests-ci`, Wave 3 | `reviewer-foundation`: approved (`#17`) | `65f1029` |

---

## 4. Detailed Subsystem Tracker (`PLAN.md` §§1–11)

### 4.1 Toolchain, Module Lock, Logging & Configuration (`PLAN.md` §§1.2, 9, 10.2)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `mise` toolchain & tasks (`go 1.27.5`, `golangci-lint 2.16.0`, `govulncheck v1.11.0`, `kind v0.33.0`, `kubectl v1.38.0`, `shellcheck 0.12.0`, `syft 1.58.0`, `cosign v3.1.7`) | `mise.toml` | **Completed** | `mise-tooling` | `reviewer-foundation`: approved (`#9`) | All 8 tools verified via `mise exec --`; `7ce4a34` |
| Go 1.27 module & 8 approved dependency families (`k8s.io v0.37.4`, `controller-runtime v0.25.3`, `cilium v1.20.6`, `network-policy-api`, `go-sdk`, `coder/websocket`, `caarlos0/env/v11`, `pflag`) | `go.mod`, `go.sum`, `internal/tools/deps.go`, `PLAN.md` | **Completed** | `foundation` | `reviewer-foundation`: approved (`#19`) | `verify`, `tidy -diff`, `govulncheck` clean; `475f85e` |
| Structured JSON `slog` + closure-backed `Secret` + map/`http.Header` scrubbing | `internal/logging/**` | **Completed** | `foundation` | `reviewer-foundation`: approved (`#19`) | `-race` PASS; `475f85e` |
| Env-first + `pflag` config, domain migration helpers, fail-closed `Validate()`, `IsCIDRBlocked()` | `internal/config/**` | **Completed** | `foundation` | `reviewer-foundation`: approved (`#19`) | `-race` PASS; `475f85e` |

### 4.2 4-Layer Admission Security Hardening (`PLAN.md` §§3.1–3.4, 11.2)

| Layer / Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Layer 1: `MutatingWebhookConfiguration` & cluster-wide VAP CEL (incl. `pods/status` & `pods/ephemeralcontainers`) | `deploy/base/mutatingwebhook.yaml`, `validatingadmissionpolicy.yaml` | **Completed** | `manifests-ci` | `reviewer-foundation`: approved (`#17`) | `kubectl kustomize` + typed unmarshal OK; `65f1029` |
| Layers 1 & 4: `/mutate-pod` (`PodMutator`, `NewHTTPHandler`), strict JSON anti-smuggling (`strict_json.go`), UUIDv4 `pod-id`, mount/device collision fail-close, split-trust mounts, real K8s CEL tests | `internal/admission/**` | **In Review / Fixing**. Round 1 fixes committed [UNREVIEWED] | `admission` | `reviewer-sec`: Round 1 findings `#32` → fixes `#41` → **Round 2 pending** | `-race` PASS (85.7% cov), lint 0; `3ae36ce` [UNREVIEWED] |
| Layer 2: namespace gate & `AUTHORIZED_SUBJECTS` allowlist | VAP, `internal/config`, `internal/identity` | **Completed** | `manifests-ci`, `foundation`, `identity-peer` | Approved (`#17`, `#19`, `#38`) | `65f1029`, `475f85e`, `029d633` |
| Layer 3: server-side `TokenReview` UID→`pod-id` binding (cached + direct `APIReader` fallback) | `internal/identity/identity.go` | **Completed** | `identity-peer` | `reviewer-sec`: approved (`#38`) | `-race` PASS (82.1%); `029d633` |

### 4.3 Caller Identity, Attestation & Active-Active `:8444` Peer RAM (`PLAN.md` §§2.2, 4, 11.3)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| RFC 8785 JCS canonicalizer (unpaired-surrogate rejection), 5-tool normalizer, single-use `MemoryStore` + non-destructive `HashInspector`, RAM-only `PromptStore` | `internal/attest/**` | **Completed** | `identity-peer` | `reviewer-sec`: approved (`#38`) | `-race` PASS (82.8%); `029d633` |
| `EndpointSlice` discovery (SSRF-filtered), TLS 1.3 `CertReloader` (DNS-SAN-only + CA hot rotation), peer `TokenReview` cache, `:8444` server/client (`inspect-hash`, `pop-attestation`, `prompt`) | `internal/peer/**` | **Completed** | `identity-peer` | `reviewer-sec`: approved (`#38`) | `-race` PASS (73.9%); `029d633` |
| `VerifiedCaller`, `Resolver`, `OutOfBandHookAttestor` (`POST /api/v1/attest` + 2-phase `ResolveMCPCall`) | `internal/identity/**` | **Completed** | `identity-peer` | `reviewer-sec`: approved (`#38`) | `-race` PASS (82.1%); `029d633` |

### 4.4 NetworkPolicy Backends & 5-Stage Deterministic Validator (`PLAN.md` §§6, 11.4)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 3 backends (`NetworkPolicy`, `CiliumNetworkPolicy` + `k8s:`-scoped selectors + `rules.dns` + `Sanitize()`, `ClusterNetworkPolicy` `v1beta1`/`v1alpha2`), `hardenedNamespaceSelector`, `ValidateLabelSelector`, dedup, 64-bit `PolicyName` | `internal/policy/**` | **In Review / Fixing**. Round 1 fixes committed [UNREVIEWED] | `policy-validation` | `reviewer-core`: Round 1 findings `#36` → fixes `#42` → **Round 2 pending** | `-race` PASS (88.7%), lint 0; `5ac1136` [UNREVIEWED] |
| 5-stage validator (exact Stage 1 FQDN message, Stage 2 syntax + set-duplicate rejection, Stage 3 CIDR + bidirectional glob FQDN blocklist, Stage 4 live pod check, Stage 5 `Render` + `DryRunAll`) | `internal/validation/**` | **In Review / Fixing**. Round 1 fixes committed [UNREVIEWED] | `policy-validation` | `reviewer-core`: **Round 2 pending** | `-race` PASS (94.3%), lint 0; `5ac1136` [UNREVIEWED] |

### 4.5 `NetworkAccessRequest` CRD & Lifecycle Reconciler (`PLAN.md` §§7, 11.6)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| NAR Go API, `DeepCopy`, namespaced CRD YAML (7 printer columns, zero `userPrompt`, zero aggregation labels, CEL rule) | `api/v1alpha1/**`, `deploy/crds/**` | **Completed** | `foundation` | `reviewer-foundation`: approved (`#19`) | `-race` PASS; `475f85e` |
| Leader-elected reconciler, expiry sweeper, turn/session/pod-delete/manual-CR revocation, `REVIEW_TIMEOUT`, `AUDIT_RETENTION` GC, outbound alert dispatch | `internal/controller/**` | **Pending — Wave 3** | TBD | Pending | — |

### 4.6 Review Subsystems: LLM, Human Card & 6 Notification Channels (`PLAN.md` §§8, 11.5)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| LLM auto-reviewer (`chat_completions` + `responses`, delimiter isolation, fail-closed fallback) | `internal/review/llm/**` | **In Review / Fixing**. Mid-fix snapshot [UNREVIEWED] | `review-engine` | `reviewer-core`: Round 1 findings `#37`; **fix summary never posted** | `-race` PASS (81.3%), lint 0; `5c8837c` [UNREVIEWED] |
| Human review coordinator (256-bit token, optimistic concurrency, TTL clamp, preset/custom deny) & strict-CSP HTML card + `/decide` | `internal/review/human/**` | **In Review / Fixing**. Mid-fix snapshot [UNREVIEWED] | `review-engine` | `reviewer-core`: same as above | `-race` PASS (76.2%), lint 0; `5c8837c` [UNREVIEWED] |
| 6 notifiers (`webhook`, `ntfy`, `matrix`, `discord` Gateway WS, `telegram`, `pushover`) + `Dispatcher` | `internal/review/notifier/**` | **In Review / Fixing**. Mid-fix snapshot [UNREVIEWED] | `review-engine` | `reviewer-core`: same as above | `-race` PASS (72.7%), lint 0; `5c8837c` [UNREVIEWED] |

### 4.7 MCP Server, Lifecycle HTTP Endpoints, Harness Hooks & Entrypoint (`PLAN.md` §§4.2, 5, 10.1, 11.6)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 6 reference harness hooks + shared `karinokagi-hook.sh` + 12-suite test harness | `deploy/hooks/**` | **Completed** | `manifests-ci` | `reviewer-foundation`: approved (`#17`) | `shellcheck` 0 + 12/12 PASS; `65f1029` |
| Stateless Streamable-HTTP MCP server (5 tools, dynamic schema, `caller.PodUID` scoping, informer wakeup) & `/api/v1/lifecycle/{turn-end,session-end}` | `internal/mcpserver/**` | **Pending — Wave 3** | TBD | Pending | — |
| Main binary wiring (manager, leader election, `:8080`/`:8443`/`:8444`/`:8082`, graceful shutdown) | `cmd/karinokagi/main.go` | **Pending — Wave 3** | TBD | Pending | — |

### 4.8 Deployment Manifests, Container & CI/CD (`PLAN.md` §§10.1, 10.3)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| HA base manifests (restricted PSS, least-privilege RBAC, 2-replica anti-affinity, PDB, ClusterIP + headless peer, 2-tier ECDSA P-256 PKI, webhook, VAP) | `deploy/base/**` | **Completed** | `manifests-ci` | `reviewer-foundation`: approved (`#17`) | `65f1029` |
| Rootless digest-pinned `Dockerfile` | `Dockerfile` | **Completed** | `manifests-ci` | `reviewer-foundation`: approved (`#17`) | Digests verified live; `65f1029` |
| SHA-pinned GitHub Actions (`ci.yaml`, `release.yaml`) | `.github/workflows/**` | **Completed** | `manifests-ci` | `reviewer-foundation`: approved (`#17`) | 8 SHAs verified via `git ls-remote`; `65f1029` |

### 4.9 Testing & Verification Suites (`PLAN.md` §11)

Latest run, performed by `plan-docs` on 2026-12-28: `mise exec -- go test -race -count=1 -cover` and `golangci-lint run` on all Wave 2 [UNREVIEWED] packages.

| Suite | Scope | Status | Latest Verified Result |
| :--- | :--- | :--- | :--- |
| Wave 1 unit & contract tests | `api/v1alpha1`, `internal/config`, `internal/logging` | **Completed** | `-race -shuffle=on` PASS; lint 0; vulncheck 0 |
| Multi-harness hook tests | `deploy/hooks/test_hooks.sh` | **Completed** | `shellcheck` 0; 12/12 PASS |
| Identity / attestation / peer | `internal/attest`, `internal/peer`, `internal/identity` | **Completed** | PASS (82.8% / 73.9% / 82.1%); lint & vulncheck clean (`029d633`) |
| Admission + real K8s CEL | `internal/admission` | **[UNREVIEWED]** | PASS (85.7%); lint 0 (`3ae36ce`) |
| Policy + validator | `internal/policy`, `internal/validation` | **[UNREVIEWED]** | PASS (88.7% / 94.3%); lint 0 (`5ac1136`) |
| Review engine + 6 notifiers | `internal/review/{human,llm,notifier}` | **[UNREVIEWED]** | PASS (76.2% / 81.3% / 72.7%); lint 0 (`5c8837c`) |
| Controller, MCP & live `kind` E2E | `internal/controller`, `internal/mcpserver`, `test/e2e` | **Pending — Wave 3** | — |

---

## 5. Remaining Work

### 5.1 Wave 2 close-out (required before Wave 3 integrates these packages)

1. **`reviewer-sec` → `admission` Round 2:** verify the `#41` fixes against `#32` (checklist in [`REVIEWER-SEC.md`](./REVIEWER-SEC.md) §2.2). On approval, `3ae36ce` becomes the reviewed state. Any further fixes go in a new path-scoped commit.
2. **`reviewer-core` → `policy-validation` Round 2:** verify the `#42` fixes against `#36` (checklist in [`REVIEWER-CORE.md`](./REVIEWER-CORE.md) §2.1).
3. **`review-engine` → finish and re-submit:** post a complete fix summary for all 5 groups in `#37`. Grep inspection suggests every group was touched in `5c8837c`, but completeness is unconfirmed. Then `reviewer-core` runs Round 2 (checklist in [`REVIEWER-CORE.md`](./REVIEWER-CORE.md) §2.2).
4. Once all three are approved, `reviewer-sec` and `reviewer-core` post their `[done]` summaries to the coordinator.

### 5.2 Wave 3

- `internal/controller`: leader-elected NAR reconciler, expiry/turn/session/pod-delete revocation, `REVIEW_TIMEOUT`, `AUDIT_RETENTION` GC, label-based CNP cleanup, alert dispatch with `status.notifiedAt`.
- `internal/mcpserver`: stateless Streamable-HTTP MCP with 5 tools, dynamic schema, strict `caller.PodUID` scoping, informer-driven wakeup, and lifecycle endpoints.
- `cmd/karinokagi/main.go`: wire config, logger, manager, webhook, peer server, MCP/HTTP, probes, and graceful shutdown.
- `test/e2e`: live `kind` suite (admission + VAP, 3 backends, active-active failover, revocation paths).
- Re-verify the deploy manifests and RBAC against the actual reconciler and MCP server resource access.
