# KariNoKagi — Implementation Progress Tracker

**Last Updated:** 2026-12-27 (Wave 1 complete; Wave 2 in progress — `identity-peer` committed, 3 packages in Carbon High review/fixing; Wave 3 pending)  
**Source Plan:** [`PLAN.md`](./PLAN.md) (`karinokagi.jjgadgets.tech`, Go `1.27` via `mise.toml`)  
**Engineering & Security Notes:** [`PLAN-COMMENTS.md`](./PLAN-COMMENTS.md)

---

## 1. Executive Summary

| Wave | Scope | Status | Reviewer(s) | Commits on Local `main` |
| :--- | :--- | :--- | :--- | :--- |
| **Wave 1** | `mise` toolchain, Go 1.27 module lock, `slog` redaction, config, NAR CRD, HA manifests, VAP CEL, 6 harness hooks, rootless `Dockerfile`, CI/CD | **Completed** | `@reviewer-foundation` (Carbon High — Approved) | `7ce4a34`, `65f1029`, `475f85e` |
| **Wave 2** | Admission webhook + VAP CEL tests, Identity/Attestation/Peer RAM (`:8444`), 3 Policy backends + 5-stage Validator, LLM + Human Review + 6 Notifiers | **In Review / Fixing** (`1/4` committed) | `@reviewer-sec`, `@reviewer-core` (Carbon High) | `029d633` (`identity-peer`); 3 packages in fix/re-review |
| **Wave 3** | NAR Lifecycle Reconciler & Expiry Sweeper, Stateless Streamable-HTTP MCP Server (5 tools), `cmd/karinokagi/main.go` wiring, Live `kind` E2E Test Suite | **Pending — Wave 3** | Planned (Carbon High) | — |

---

## 2. Local Git Commit Ledger (`main`)

| Short SHA | Commit Message | Owning Worker | Reviewer Sign-Off |
| :--- | :--- | :--- | :--- |
| `a7bbc36` | `Initial commit` | repo bootstrap | — |
| `7ce4a34` | `build(mise): pin Go 1.27, CI, SBOM, signing, and E2E toolchain in mise.toml` | `@mise-tooling` | `@reviewer-foundation` Approved (`#9`) |
| `65f1029` | `feat(deploy,ci): add HA manifests, VAP CEL guard, multi-harness hooks, Dockerfile, and CI/release workflows` | `@manifests-ci` | `@reviewer-foundation` Approved (`#17`) |
| `475f85e` | `feat(foundation): add PLAN.md, Go 1.27 module lock, slog redaction, config, and NetworkAccessRequest CRD` | `@foundation` | `@reviewer-foundation` Approved (`#19`) |
| `029d633` | `feat(identity,peer): implement TokenReview pod-id binding, hook attestation, and peer RAM lookup` | `@identity-peer` | `@reviewer-sec` Approved (`#38`) |

---

## 3. Phased Roadmap Status (`PLAN.md` §12)

| Phase | `PLAN.md` §12 Deliverable | Status | Owner(s) | Reviewer Sign-Off | Commit SHA(s) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 1** | Module bootstrap (`go.mod` Go 1.27), `mise.toml`, `slog` JSON redaction, `caarlos0/env` + `pflag` config, `api/v1alpha1` NAR CRD | **Completed** | `@mise-tooling`, `@foundation` | `@reviewer-foundation` Approved | `7ce4a34`, `475f85e` |
| **Phase 2** | 4-layer Admission (`/mutate-pod` + VAP CEL tests) & Caller Identity / Out-of-Band Attestation / `:8444` Peer RAM | **In Review / Fixing** (`identity-peer` Completed; `admission` Fixing `#32`) | `@admission`, `@identity-peer` | `@reviewer-sec` (`identity-peer` Approved `#38`; `admission` Round 1 changes `#32`) | `029d633` (`admission` pending) |
| **Phase 3** | 3 Policy Backends (`kubernetes`, `cilium`, `kube-network-policies`) & 5-Stage Deterministic Pre-Review Validator | **In Review / Fixing** (Fixing `#36`) | `@policy-validation` | `@reviewer-core` (Round 1 changes `#36`) | Pending approval |
| **Phase 4** | Leader-Elected `NetworkAccessRequest` Reconciler, TTL/Turn/Session/Pod-Delete Revocation, `REVIEW_TIMEOUT`, `AUDIT_RETENTION` GC | **Pending — Wave 3** | Wave 3 (TBD) | Pending | — |
| **Phase 5** | LLM Auto-Reviewer (Chat Completions & Responses API), Signed HTML Review Card + Callbacks, 6 Notification Providers | **In Review / Fixing** (Fixing `#37`) | `@review-engine` | `@reviewer-core` (Round 1 changes `#37`) | Pending approval |
| **Phase 6** | Stateless Streamable-HTTP MCP Server (5 tools + dynamic `MAX_GRANT_TTL` schema), Multi-Replica Watch Wakeup, & 6 Harness Hooks | **Partial** (6 Harness Hooks Completed; MCP Server Pending — Wave 3) | `@manifests-ci` (hooks), Wave 3 (MCP server) | `@reviewer-foundation` Approved hooks (`#17`); MCP pending | `65f1029` (hooks) |
| **Phase 7** | HA Manifests (`deploy/base/`), Rootless Digest-Pinned `Dockerfile`, SHA-Pinned CI/CD (`ci.yaml`, `release.yaml`), Full Unit + E2E Verification | **Partial** (Manifests/Dockerfile/CI Completed; `cmd/karinokagi` & E2E Pending — Wave 3) | `@manifests-ci`, Wave 3 | `@reviewer-foundation` Approved (`#17`); E2E pending | `65f1029` |

---

## 4. Detailed Subsystem Tracker (`PLAN.md` §§1–11)

### 4.1 Toolchain, Module Lock, Logging & Configuration (`PLAN.md` §§1.2, 9, 10.2)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `mise` Toolchain & Tasks (`go 1.27.5`, `golangci-lint 2.16.0`, `govulncheck v1.11.0`, `kind v0.33.0`, `kubectl v1.38.0`, `shellcheck 0.12.0`, `syft 1.58.0`, `cosign v3.1.7`) | `mise.toml` | **Completed** | `@mise-tooling` | `@reviewer-foundation` Approved (`#9`) | All 8 tools verified via `mise exec --`; `7ce4a34` |
| Go 1.27 Module & 8 Approved Dependency Families (`k8s.io v0.37.4`, `controller-runtime v0.25.3`, `cilium v1.20.6`, `network-policy-api`, `go-sdk`, `coder/websocket`, `caarlos0/env/v11`, `pflag`) | `go.mod`, `go.sum`, `internal/tools/deps.go`, `PLAN.md` | **Completed** | `@foundation` | `@reviewer-foundation` Approved (`#19`) | `mise run verify`, `go mod tidy -diff`, `go build -tags=tools ./internal/tools/...`, `govulncheck` clean; `475f85e` |
| Structured JSON `slog` + Closure-Backed `Secret`/`Redacted` + Map/`http.Header` Scrubbing | `internal/logging/logging.go`, `logging_test.go` | **Completed** | `@foundation` | `@reviewer-foundation` Approved (`#19`) | `go test -race -shuffle=on ./internal/logging/...` PASS; `475f85e` |
| Env-First + `pflag` Config, Domain Migration Helpers (`DOMAIN_PREFIX`, `LEGACY_DOMAIN_PREFIXES`), Fail-Closed `Validate()`, `IsCIDRBlocked()` (CGNAT allowed, RFC1918/metadata/4in6/NAT64 blocked) | `internal/config/domain.go`, `config.go`, `config_test.go` | **Completed** | `@foundation` | `@reviewer-foundation` Approved (`#19`) | `go test -race -shuffle=on ./internal/config/...` PASS; `475f85e` |

### 4.2 4-Layer Admission Security Hardening (`PLAN.md` §§3.1–3.4, 11.2)

| Layer / Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Layer 1 — `MutatingWebhookConfiguration` & Cluster-Wide `ValidatingAdmissionPolicy` CEL (including `pods/status` & `pods/ephemeralcontainers` `UPDATE`) | `deploy/base/mutatingwebhook.yaml`, `deploy/base/validatingadmissionpolicy.yaml` | **Completed** | `@manifests-ci` | `@reviewer-foundation` Approved (`#17`) | `kubectl kustomize deploy/base` + typed K8s unmarshaling OK; `65f1029` |
| Layer 1 & Layer 4 — `/mutate-pod` Webhook (`PodMutator`, `NewHTTPHandler`), Unconditional UUIDv4 `pod-id`, Collision Fail-Close, Split-Trust Mounts, Real K8s CEL Unit Tests | `internal/admission/mutator.go`, `http.go`, `mutator_test.go`, `mutator_internal_test.go`, `vap_cel_test.go` | **In Review / Fixing** | `@admission` | `@reviewer-sec` Round 1 changes requested (`#32`: JSON duplicate-key/case-fold smuggling, relative `mountPath` & `VolumeDevices`, strict `AdmissionReview` typing) | Round 1 tests 89.5% cov; awaiting Round 2 fixes & commit |
| Layer 2 — Namespace Gate & `AUTHORIZED_SUBJECTS` Allowlist | `deploy/base/validatingadmissionpolicy.yaml`, `internal/config/config.go`, `internal/identity/identity.go` | **Completed** | `@manifests-ci`, `@foundation`, `@identity-peer` | Approved (`#17`, `#19`, `#38`) | Unit & CEL verified; `65f1029`, `475f85e`, `029d633` |
| Layer 3 — Server-Side `TokenReview` UID-to-`pod-id` Binding (Cached + Direct `APIReader` Fallback) | `internal/identity/identity.go`, `identity_test.go` | **Completed** | `@identity-peer` | `@reviewer-sec` Approved (`#38`) | `go test -race -shuffle=on ./internal/identity/...` PASS (82.1% cov); `029d633` |

### 4.3 Caller Identity, Attestation & Active-Active `:8444` Peer RAM (`PLAN.md` §§2.2, 4, 11.3)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| RFC 8785 JCS Canonicalizer (with unpaired UTF-16 surrogate rejection), 5-Tool Normalizer, Single-Use `MemoryStore` + Non-Destructive `HashInspector`, RAM-Only `PromptStore` | `internal/attest/canonical.go`, `store.go`, `prompt_store.go`, `attest_test.go` | **Completed** | `@identity-peer` | `@reviewer-sec` Approved (`#38`) | `go test -race -shuffle=on ./internal/attest/...` PASS (82.8% cov); `029d633` |
| `EndpointSlice` Peer Discovery (SSRF-filtered), Dynamic TLS 1.3 `CertReloader` (DNS-SAN-only + CA hot rotation), `TokenReview` Peer Auth Cache, `:8444` Server & Client (`inspect-hash`, `pop-attestation`, `prompt`) | `internal/peer/tls.go`, `discovery.go`, `auth.go`, `server.go`, `client.go`, `peer_test.go` | **Completed** | `@identity-peer` | `@reviewer-sec` Approved (`#38`) | `go test -race -shuffle=on ./internal/peer/...` PASS (73.9% cov); `029d633` |
| `VerifiedCaller`, `Resolver` Interface, `OutOfBandHookAttestor` (`POST /api/v1/attest` + 2-phase local/peer `ResolveMCPCall`) | `internal/identity/identity.go`, `attestor.go`, `identity_test.go` | **Completed** | `@identity-peer` | `@reviewer-sec` Approved (`#38`) | `go test -race -shuffle=on ./internal/identity/...` PASS (82.1% cov); `029d633` |

### 4.4 NetworkPolicy Backends & 5-Stage Deterministic Validator (`PLAN.md` §§6, 11.4)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 3 Policy Backends (`kubernetes` `NetworkPolicy`, `cilium` `CiliumNetworkPolicy` + `rules.dns` + `Sanitize()`, `kube-network-policies` `ClusterNetworkPolicy` `v1beta1`/`v1alpha2`) + `AddToScheme` | `internal/policy/policy.go`, `kubernetes.go`, `cilium.go`, `cnp.go`, `policy_test.go` | **In Review / Fixing** | `@policy-validation` | `@reviewer-core` Round 1 changes requested (`#36`: Cilium synthetic label smuggling & `k8s:` scoping, data-plane blocked-NS `NotIn` exclusions, `+listType=set` dedup, `PolicyName` hash width) | Round 1 tests PASS; awaiting Round 2 fixes & commit |
| 5-Stage Deterministic Pre-Review Validator (Stage 1 exact FQDN unsupported error, Stage 2 syntax, Stage 3 CIDR/FQDN blocklists, Stage 4 live target-pod check, Stage 5 `Render` + `DryRunAll`) | `internal/validation/validator.go`, `validator_test.go` | **In Review / Fixing** | `@policy-validation` | `@reviewer-core` Round 1 changes requested (`#36`: bidirectional glob `fqdnPatternsOverlap` hardening, duplicate set rejection, `PodUnknown`/terminating NS filtering) | Round 1 tests PASS; awaiting Round 2 fixes & commit |

### 4.5 `NetworkAccessRequest` CRD & Lifecycle Reconciler (`PLAN.md` §§7, 11.6)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `NetworkAccessRequest` Go API (`karinokagi.jjgadgets.tech/v1alpha1`), `DeepCopy`, Namespaced CRD YAML (`nar`, 7 printer columns, zero `userPrompt`, zero `aggregate-to-view`/`edit`, CEL validation) | `api/v1alpha1/groupversion_info.go`, `networkaccessrequest_types.go`, `zz_generated.deepcopy.go`, `networkaccessrequest_test.go`, `deploy/crds/karinokagi.jjgadgets.tech_networkaccessrequests.yaml` | **Completed** | `@foundation` | `@reviewer-foundation` Approved (`#19`) | `go test -race -shuffle=on ./api/v1alpha1/...` PASS; `475f85e` |
| Leader-Elected `NetworkAccessRequest` Reconciler, Expiry Sweeper, `turn`/`session`/Pod-Delete/Manual-CR Revocation, `REVIEW_TIMEOUT`, `AUDIT_RETENTION` GC, Outbound Alert Dispatch | `internal/controller/**` | **Pending — Wave 3** | Wave 3 (TBD) | Pending | — |

### 4.6 Review Subsystems: LLM, Human Card & 6 Notification Channels (`PLAN.md` §§8, 11.5)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| OpenAI-Compatible LLM Auto-Reviewer (`chat_completions` + `responses` API, prompt-injection delimiter isolation, fail-closed fallback) | `internal/review/llm/llm.go`, `llm_test.go` | **In Review / Fixing** | `@review-engine` | `@reviewer-core` Round 1 changes requested (`#37`: static parse errors to prevent `user_prompt` log reflection, Unicode `Cf`/Bidi stripping, `content_filter` fail-close, redirect disable) | Round 1 tests PASS (73.7% cov); awaiting Round 2 fixes & commit |
| Human Review Coordinator (256-bit single-use token, optimistic concurrency, TTL clamping, preset + custom deny reasons) & Strict-CSP HTML Review Card + `/decide` API | `internal/review/human/token.go`, `format.go`, `coordinator.go`, `http.go`, `human_test.go` | **In Review / Fixing** | `@review-engine` | `@reviewer-core` Round 1 changes requested (`#37`: constant-time token check before phase/expiry oracle, separate Approve/Deny HTML `<form>`s, conflict retry handling) | Round 1 tests PASS (72.9% cov); awaiting Round 2 fixes & commit |
| 6 Notification Providers (`webhook`, `ntfy`, `matrix` `/sync`, `discord` Gateway WS + Select/Modal, `telegram` `getUpdates` + `ForceReply`, `pushover`) & Multi-Provider `Dispatcher` | `internal/review/notifier/{notifier,webhook,ntfy,matrix,discord,telegram,pushover}.go`, `notifier_test.go`, `discord_test.go` | **In Review / Fixing** | `@review-engine` | `@reviewer-core` Round 1 changes requested (`#37`: 15s timeout vs 30s long-poll fix, Matrix capability URL & cross-NS ref fix, Discord channel/modal/Gateway hardening, Telegram `chat.id` isolation) | Round 1 tests PASS (72.0% cov); awaiting Round 2 fixes & commit |

### 4.7 MCP Server, Lifecycle HTTP Endpoints, Harness Hooks & Entrypoint (`PLAN.md` §§4.2, 5, 10.1, 11.6)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 6 Reference Harness Hooks (`Qwen Code`, `Claude Code`, `Codex`, `DeepSeek Harness`, `Hermes Agent`, `OpenCode`) + Shared `karinokagi-hook.sh` + 12-Suite Test Harness | `deploy/hooks/karinokagi-hook.sh`, `claude-code.settings.json`, `qwen-code.settings.json`, `codex.hooks.json`, `deepseek-harness.hooks.json`, `hermes_plugin.py`, `opencode-plugin.ts`, `README.md`, `test_hooks.sh` | **Completed** | `@manifests-ci` | `@reviewer-foundation` Approved (`#17`) | `mise run test-hooks`: `shellcheck` 0 warnings + 12/12 PASS (incl. live Node.js `opencode-plugin.ts`); `65f1029` |
| Stateless Streamable-HTTP MCP Server (`/mcp`, 5 tools with dynamic `MAX_GRANT_TTL` / `VALIDITY_MODE` schema, strict `caller.PodUID` scoping, multi-replica informer wakeup) & `/api/v1/lifecycle/{turn-end,session-end}` | `internal/mcpserver/**` | **Pending — Wave 3** | Wave 3 (TBD) | Pending | — |
| Main Binary Wiring (manager, leader election, `:8080` MCP/HTTP, `:8443` webhook TLS, `:8444` peer TLS, `:8082` probes, graceful shutdown) | `cmd/karinokagi/main.go` | **Pending — Wave 3** | Wave 3 (TBD) | Pending | — |

### 4.8 Deployment Manifests, Container & CI/CD (`PLAN.md` §§10.1, 10.3)

| Component | Paths | Status | Owner | Reviewer | Verification & Commit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| HA Kubernetes Base Manifests (Restricted PSS Namespace, Least-Privilege RBAC, 2-Replica Anti-Affinity Deployment, PDB, ClusterIP + Headless Peer Services, 2-Tier ECDSA P-256 `cert-manager` PKI, Webhook, VAP) | `deploy/base/{kustomization,namespace,rbac,deployment,pdb,services,cert-manager,mutatingwebhook,validatingadmissionpolicy}.yaml` | **Completed** | `@manifests-ci` | `@reviewer-foundation` Approved (`#17`) | `kubectl kustomize deploy/base` + strict K8s struct unmarshal OK; `65f1029` |
| Rootless Digest-Pinned Multi-Stage `Dockerfile` (`golang:1.27-bookworm` -> `distroless/static-debian12:nonroot`, `USER 65532:65532`) | `Dockerfile` | **Completed** | `@manifests-ci` | `@reviewer-foundation` Approved (`#17`) | Both OCI index `@sha256` digests verified live against Docker Hub & GCR; `65f1029` |
| Supply-Chain Hardened GitHub Actions (`ci.yaml` & `release.yaml` — SHA-pinned actions, `jdx/mise-action`, `go mod tidy -diff`, `golangci-lint`, `govulncheck`, multi-arch `amd64`/`arm64`, `syft` SPDX SBOMs, keyless `cosign`) | `.github/workflows/ci.yaml`, `.github/workflows/release.yaml` | **Completed** | `@manifests-ci` | `@reviewer-foundation` Approved (`#17`) | All 8 action 40-char commit SHAs verified via `git ls-remote`; `65f1029` |

### 4.9 Testing & Verification Suites (`PLAN.md` §11)

| Suite | Scope | Status | Latest Verified Result |
| :--- | :--- | :--- | :--- |
| Wave 1 Go Unit & Contract Tests | `api/v1alpha1`, `internal/config`, `internal/logging` | **Completed** | `mise run test` (`-race -shuffle=on`) PASS; `lint` 0 issues; `vulncheck` 0 vulns |
| Multi-Harness Hook Test Suite | `deploy/hooks/test_hooks.sh` + `shellcheck` + Node.js TS runtime | **Completed** | `mise run test-hooks`: 0 warnings, 12/12 PASS |
| Wave 2 Identity / Attestation / Peer Tests | `internal/attest`, `internal/peer`, `internal/identity` | **Completed** | `go test -race -shuffle=on -cover`: PASS (82.8% / 73.9% / 82.1%); `lint` & `vulncheck` clean (`029d633`) |
| Wave 2 Admission + Real K8s CEL Tests | `internal/admission` (`mutator_test.go`, `vap_cel_test.go`) | **In Review / Fixing** | Round 1 PASS (89.5% cov); hardening fixes from `#32` in progress |
| Wave 2 Policy + Validator Tests | `internal/policy`, `internal/validation` | **In Review / Fixing** | Round 1 PASS; hardening fixes from `#36` in progress |
| Wave 2 Review Engine + 6 Notifiers Tests | `internal/review/{llm,human,notifier}` | **In Review / Fixing** | Round 1 PASS (73.7% / 72.9% / 72.0% cov); hardening fixes from `#37` in progress |
| Wave 3 Controller, MCP & Live `kind` E2E Tests | `internal/controller`, `internal/mcpserver`, `test/e2e` | **Pending — Wave 3** | Pending Wave 3 implementation |
