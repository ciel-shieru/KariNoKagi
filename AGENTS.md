# AGENTS.md — KariNoKagi (`karinokagi.jjgadgets.tech`)

**KariNoKagi** (仮の鍵 — *"temporary key"*) is a fail-closed, Active-Active HA Kubernetes controller and stateless Streamable-HTTP MCP server that grants enrolled AI agent Pods temporary, least-privilege L3/L4 egress (`NetworkPolicy`, `CiliumNetworkPolicy`, or `ClusterNetworkPolicy`) via out-of-band harness hook attestation, 5-stage deterministic validation, and LLM or human review.

---

## Repository Layout Map

```text
.
├── AGENTS.md                       # You are here — non-negotiable rules, traps & doc index
├── README.md                       # User-facing overview, Helm OCI + cosign install guide
├── mise.toml                       # SOLE dev/CI/E2E toolchain manager & task runner
├── go.mod / go.sum                 # Go 1.27.5 module (16 packages, 14 direct requires)
├── Dockerfile                      # Multi-arch digest-pinned distroless rootless (65532:65532)
├── api/v1alpha1/                   # NetworkAccessRequest (NAR) CRD Go types & DeepCopy
├── cmd/karinokagi/                 # Active-Active HA manager wiring, :8080/:8443/:8444 servers
├── internal/
│   ├── admission/                  # /mutate-pod webhook, strict JSON anti-smuggling (delegates to internal/jsonstrict), VAP CEL tests
│   ├── attest/                     # RFC 8785 JCS canonicalizer, single-use MemoryStore, PromptStore
│   ├── config/                     # Env-first + pflag config, domain helpers, CIDR/FQDN guardrails
│   ├── controller/                 # Leader-elected NARReconciler, LifecycleManager, Sweeper
│   ├── identity/                   # TokenReview Layer 2/3 verification, OutOfBandHookAttestor
│   ├── jsonstrict/                 # Shared strict JSON parser across all 5 untrusted JSON boundaries (ADR 0019)
│   ├── logging/                    # Structured JSON slog, closure-backed Secret/Redacted scrubbing
│   ├── mcpserver/                  # Stateless Streamable-HTTP /mcp (5 tools) + /api/v1/lifecycle/*
│   ├── peer/                       # EndpointSlice discovery, TLS 1.3 CertReloader, :8444 RAM mesh
│   ├── policy/                     # 3 backends: kubernetes, cilium, kube-network-policies (CNP)
│   ├── review/
│   │   ├── llm/                    # OpenAI Chat Completions + Responses fail-closed reviewer
│   │   ├── human/                  # 256-bit callback tokens, Coordinator, strict-CSP HTML card
│   │   └── notifier/               # Dispatcher + 6 channels (webhook, ntfy, matrix, discord, telegram, pushover)
│   ├── tools/                      # //go:build tools pre-pinned test/CEL imports
│   └── validation/                 # 5-stage deterministic pre-review validator (incl. DryRunAll)
├── deploy/
│   ├── helm/                       # SOLE install method: OCI Helm chart on bjw-s-labs/common 5.5.2
│   │   ├── Chart.yaml / Chart.lock # Pinned library dependency (charts/*.tgz is gitignored)
│   │   ├── crds/                   # NetworkAccessRequest CRD YAML
│   │   ├── values.yaml             # Fail-closed defaults (zero plaintext secrets; existingSecret)
│   │   ├── values.karinokagi.schema.json # Tracked $ref source -> composed to values.schema.json
│   │   ├── scripts/build-schema.sh # Offline $ref resolver for Helm v4.3.3 GHSA-93vf-7wpc-3qjq
│   │   └── templates/              # common.yaml, _helpers.tpl, cert-manager, mutatingwebhook, vap, rbac
│   └── hooks/                      # Shared karinokagi-hook.sh + 6 harness configs + 12-suite test_hooks.sh + 15-suite test_hooks_part2.sh
├── test/
│   ├── e2e/                        # //go:build e2e: 2-replica Active-Active harness + kind cluster E2E
│   └── llmeval/                    # //go:build llmeval: offline dataset integrity + opt-in pinned-model adversarial eval
├── .github/workflows/              # SHA-pinned build.yaml (build abstraction: binaries/image/chart), release.yaml (release: published → sign/attest/upload), ci.yaml (verify/test gate, reusable), e2e-kind.yaml (kind E2E) — see ADRs 0014–0015
└── .agents/docs/                   # Deep agent docs, PLAN*.md, REVIEWER-*.md, and ADRs (0001–0019)
```

---

## Non-Negotiable Hard Rules

1. **Fail-Closed Across Every Trust Boundary:** Any ambiguity, parse error, missing header/claim, peer error, timeout, unrecognized phase, or backend mismatch MUST deny/reject. Never add an `allow` error fallback.
2. **Zero Persistence or Logging of `user_prompt` or Credentials:**
   - Captured `user_prompt` exists **only in RAM** (`attest.MemoryStore`, `attest.PromptStore`, in-flight `llm.ReviewInput`, and `GET /review/{ns}/{name}` HTML rendering). It MUST NEVER be stored in `NetworkAccessRequest` CRs, Kubernetes `Secret`s, ConfigMaps, disk (except local 0600 temp files in the agent pod shredded on turn/session end), external chat/webhook alerts, or logs.
   - Wrap all credentials in closure-backed `logging.Secret` (`internal/logging/logging.go`). Implement value-receiver `LogValue()`, `String()`, and `GoString()` redaction on any struct carrying prompts or tokens (`VerifiedCaller`, `AttestRequest`, `attest.Record`, `peer.PromptResponse`).
   - Return **static error strings** from LLM output parsing (`parseStrictDecision`) and scrub `*url.Error` / callback tokens (`sanitizeNotifyError`) so untrusted input or secrets never reflect into `slog`.
3. **Go 1.27 Idiomatic, DRY, Idempotent Code:** Target `go 1.27.5` (`mise` `1.27.5`). Prefer stdlib (`log/slog`, `net/netip`, `http.ServeMux` method/path patterns, `slices`, `maps`, `math/rand/v2`, `html/template`, `crypto/subtle`). Never introduce unapproved dependencies; keep `go mod verify` and `go mod tidy -diff` spotless.
4. **`mise` (`mise.toml`) Is the SOLE Toolchain Manager:** Run every Go, Helm, lint, vulncheck, hook, and E2E command via `mise run <task>` or `mise exec -- <cmd>`. Never rely on ambient system binaries or bypass `CGO_ENABLED=1` on `-race` tests.
5. **TDD-First & Full Verification Gates:** Write failing unit tests before or alongside every behavioral change. Before handing off or committing, ALL relevant gates MUST pass:
   - `mise run verify` and `mise exec -- go mod tidy -diff`
   - `mise run helm-lint`
   - `mise run test` (`go test -race -shuffle=on ./...`)
   - `mise run lint` and `mise exec -- golangci-lint run --build-tags=e2e ./test/e2e/...`
   - `mise run vulncheck`
   - `mise run test-hooks`
   - `mise run build`
   - `mise run e2e` (`-tags=e2e -race -shuffle=on`)
6. **Single Installation Method (Helm OCI Chart Only):** `deploy/helm/` built on pinned `bjw-s-labs/common` (`5.5.2`) is the ONLY deployment packaging. NEVER reintroduce Kustomize or raw duplicate manifests, and NEVER put plaintext secrets in `values.yaml` (always reference `karinokagi.existingSecret`).
7. **Mandatory Documentation & ADR Maintenance:** **All agents are expected to maintain `./.agents/docs/` whenever behavior, architecture, security invariants, or workflows change, and MUST document architectural decisions into `./.agents/docs/adr/` to answer the "why".**

---

## What to Avoid (Hard Anti-Patterns & Real Traps)

- **NEVER put `0.0.0.0/0` or `::/0` in `DefaultBlockedCIDRs()`** (`internal/config/config.go`): `netip.Prefix.Overlaps()` will block 100% of public egress and CGNAT (`100.64.0.0/10`). Broad prefixes are already blocked by `MinIPv4PrefixLen=8` / `MinIPv6PrefixLen=16` plus overlap with RFC1918/loopback/link-local/multicast/ULA.
- **NEVER define `type Secret string`**: Go's `fmt` package skips `String()`/`GoString()` on **unexported** struct fields and dumps raw `reflect.String` bytes under `%v`/`%+v`/`%#v`. Always use closure-backed `logging.Secret`.
- **NEVER trust bare `encoding/json.Decoder` at security boundaries**: It silently accepts duplicate exact keys (last-wins), case-folded struct field names (`"VolumeMounts"` → `VolumeMounts`, `"_ATTESTATION_ID"` → `_attestation_id`), and lone UTF-16 surrogates coerced to U+FFFD. Always parse via the shared `internal/jsonstrict` package (`Parse`/`ParseObject`, with `PreserveNumbers: true` for admission JSONPatching via `internal/admission/strict_json.go`) paired with exact-key allowlisting (`validatePodSchemaKeys`, `validateAllowedExactKeys`).
- **NEVER identify NARs by bare `nar.Name` across namespaces**: `NetworkAccessRequest` is namespaced; always qualify `<namespace>/<name>` or use `nar.UID` (including in Matrix commands and orphan cleanup).
- **NEVER share a short `http.Client.Timeout` with long-poll consumers**: 15s default RPC timeouts kill 30s Matrix `/sync` and Telegram `getUpdates` long-polls. Always use `cloneClientForLongPoll` (`Timeout: 0`, `CheckRedirect: noRedirectPolicy`) with per-request context deadlines.
- **NEVER attach multiple `ownerReferences` assuming OR-semantics GC**: Kubernetes only GCs when **all** owners are deleted. Namespaced policies carry one controller `OwnerReference` to the NAR (`BlockOwnerDeletion: false`, omitted when `nar.UID == ""` during `DryRunAll`); Pod deletion cleanup is actively driven by `NARReconciler`'s Pod watch and `Sweeper`.
- **NEVER trust client-supplied headers, source IPs, `pod_id`, `namespace`, or `serviceAccount`**: MCP/attest/lifecycle identity comes EXCLUSIVELY from server-side `TokenReview` + live Pod UID→`pod-id` lookup (`OutOfBandHookAttestor.ResolveDirectToken`).
- **NEVER clear `PolicyApplied=false` or delete a terminal CR past `AUDIT_RETENTION` before confirming child-policy `NotFound`**: A finalizer-held policy could stay enforced after the CR disappears. Use `deleteChildPolicyOnce` / `deleteChildPolicy` (`internal/controller/`).
- **NEVER ship an unresolved remote `$ref` in `deploy/helm/values.schema.json`**: Patched Helm `v4.3.3` (`GHSA-93vf-7wpc-3qjq`) permanently blocks external `http(s)://`/`file://` `$ref`. Edit `values.karinokagi.schema.json` and run `deploy/helm/scripts/build-schema.sh` (via `mise run helm-prepare` / `helm-lint`).
- **NEVER use `printf "%v"` on YAML numeric lists for `int64` env vars (e.g., `TELEGRAM_ALLOWED_USER_IDS`)**: YAML unmarshals numbers as `float64`, switching to scientific notation (`1.23456789e+08`) at `>= 1e6`. Preserve strings verbatim and format numbers with `printf "%d" (int64 $uid)`.
- **NEVER include capability-bearing `ReviewCardURL` (`?token=...`) in shared Matrix rooms**: Any non-allowlisted room observer could click it and approve/deny. Matrix relies strictly on allowlisted user replies (`MATRIX_ALLOWED_USERS`).
- **NEVER set a global `WriteTimeout` on the `:8080` HTTP server**: It aborts long-lived Streamable-HTTP SSE `/mcp` streams waiting on `REVIEW_TIMEOUT`. Instead, cancel `srv.BaseContext` on SIGTERM (`serveHTTPWithListener`).
- **NEVER mutate or pop local hash-only attestations before checking all peers**: Cross-replica hash-only lookups MUST run 2-phase non-destructive `InspectByInputHash` across local + ALL peers first, failing closed on any peer error or `>= 2` distinct `PodUID`s, then pop one exact ID.

---

## What to Watch Out For & Best Practices

- **Active-Active vs. Leader-Elected Split (`cmd/karinokagi/app.go`):**
  - `NeedLeaderElection() == false` (every replica): `:8080` (`/mcp`, `/api/v1/attest`, `/api/v1/lifecycle/*`, `/review/*`, `/api/v1/reviews/*/decide`), `:8443` (`/mutate-pod`), `:8444` (peer RAM HTTPS), `MemoryStore` & `PromptStore` janitors, `ClientNARWatcher` informer bridge.
  - `NeedLeaderElection() == true` (leader only): `NARReconciler`, `Sweeper`, `notifier.Dispatcher.RunConsumers` (Discord WS, Telegram `getUpdates`, Matrix `/sync`).
- **Race-Free Human Review Creation Ordering (`internal/mcpserver/server.go`):**
  1. `k8sClient.Create(nar)` with **empty** `Status.Phase` (obtains `nar.UID`, reconciler ignores empty phase until timeout).
  2. `promptStore.PutWithTrust(nar.UID, userPrompt, promptTrust, ReviewTimeout+1m)` (RAM-only, with `sync.Once` cleanup defer).
  3. `k8sClient.Status().Update(nar)` → `PhasePendingReview` (wakes leader reconciler only after prompt is in RAM).
- **Callback Token Ordering (`internal/controller/reconciler.go`):** Generate 256-bit token → commit `Status.CallbackTokenHash` (SHA-256) to Kubernetes **BEFORE** calling `NotifyAll` → retry `NotifiedAt` status update on `Conflict` so benign RV conflicts never rotate the token or resend alerts.
- **Cilium Label-Source Scoping & Data-Plane Namespace Defense (`internal/policy/`):** Always prefix Cilium selectors with `k8s:` (`labels.LabelSourceK8sKeyPrefix`), forbid `io.cilium.*`/`io.kubernetes.pod.*`/`:` keys in `ValidateLabelSelector`, pass `Spec.DeepCopy().Sanitize()`, and embed `NotIn` `EffectiveBlockedTargetNamespaces()` via `hardenedNamespaceSelector` across all 3 backends to close post-validation label-mutation TOCTOU gaps.
- **CGNAT Exception vs. IPv6 Bypass Guardrails (`internal/config/config.go`):** `100.64.0.0/10` (Tailscale/WireGuard CGNAT) is intentionally **allowed** by default, while `::ffff:0:0/96` (IPv4-mapped IPv6) and `64:ff9b::/96` (RFC 6052 NAT64) are **blocked** by default, plus `addr.Is4In6()` unmaps and re-checks IPv4 rules even if an operator customizes `BLOCKED_CIDRS`.
- **Stage 1 Precedence (`internal/mcpserver/server.go`):** On `NETWORK_POLICY_KIND=kubernetes`, Stage 1 FQDN rejection (`"FQDN/DNS based network policies are not supported by the NetworkPolicy implementation used."`) MUST run before Stage 2 duration/syntax checks.

---

## Complete `./.agents/docs/` Index

| Document | What It Provides & When to Open It |
| :--- | :--- |
| [`.agents/docs/ARCHITECTURE-AND-FLOWS.md`](./.agents/docs/ARCHITECTURE-AND-FLOWS.md) | Package dependency graph, Active-Active vs. Leader-Elected matrix, and 4 end-to-end Mermaid sequence flows (admission, hook attestation, MCP review/apply, lifecycle/revocation). **Open first when changing any runtime behavior or wiring.** |
| [`.agents/docs/SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md`](./.agents/docs/SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md) | Trust boundaries, 8 threat actors, complete control→file→symbol→test defense-in-depth matrix, and `user_prompt`/secret lifecycle invariants. **Open before touching auth, admission, validation, policy, review, or logging.** |
| [`.agents/docs/DEVELOPMENT-AND-TESTING-GUIDE.md`](./.agents/docs/DEVELOPMENT-AND-TESTING-GUIDE.md) | `mise` command cheat sheet, step-by-step extension recipes (config, backend, guardrail, MCP tool, notifier, Helm value/schema, hook), all 4 test tiers, and troubleshooting tips. **Open when adding features, editing Helm charts, or debugging tests.** |
| [`.agents/docs/adr/README.md`](./.agents/docs/adr/README.md) | Index of all 19 Architecture Decision Records (`0001`–`0019`) explaining the **"why"** behind HA peer mesh, 4-layer admission, hook attestation, policy backends, dual review, reconciler lifecycle, Go 1.27/mise, stateless MCP, strict JSON, 2-tier ECDSA PKI, post-quantum split ML-DSA-87 PKI (ADR 0013), unified `build.yaml` build abstraction & GitHub-release-driven signing (ADR 0014), continuous dev-artifact pushes under build tags (ADR 0015), OCI Helm/offline schema, layered testing, prompt-provenance trust levels with fail-closed reviewer escalation (ADR 0016), hardened LLM reviewer wire contract, orthogonal `task_support`/`policy_risk` aggregation, closed `reason_code`, and agent-justification quarantine (ADR 0017), explicit `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW`, deterministic `REQUIRE_HUMAN_*` gates, invisible-Unicode defense, honest review-card provenance, and transport/posture-file/version-logging hardening (ADR 0018), and unifying all five untrusted JSON boundaries onto `internal/jsonstrict` with `PreserveNumbers: true` for Pod admission JSONPatching (ADR 0019). **Open before questioning or altering an architectural decision, and add a new ADR for any new decision.** |
| [`.agents/docs/PLAN.md`](./.agents/docs/PLAN.md) | Original complete architecture & specification document (§§1–12) for KariNoKagi. **Open when checking original design rationale or spec details (note: Wave 4 replaced raw Kustomize manifests with `deploy/helm/`).** |
| [`.agents/docs/PLAN-PQC-PKI-MIGRATION.md`](./.agents/docs/PLAN-PQC-PKI-MIGRATION.md) | Authoritative post-quantum PKI migration spec behind [ADR 0013](./.agents/docs/adr/0013-post-quantum-split-pki-mldsa87-baseline.md): two isolated 2-tier ML-DSA-87 PKIs (webhook `:8443` + peer `:8444`), Kubernetes 1.38+ / Go 1.27.5+ / cert-manager v1.22+ (`MLDSAPrivateKeys=true` on both components) baseline, K8s ≤ 1.37 webhook-only ECDSA P-521 override, cert-manager < v1.22 peer fallback (`PEER_TLS_REQUIRE_MLDASA87=false`), and the existing P-256 cluster upgrade path. **Open when changing `deploy/helm/templates/cert-manager.yaml`, `internal/peer/tls.go`, PQC TLS wiring, or the kind K8s 1.38 E2E workflow.** |
| [`.agents/docs/PLAN-PROGRESS.md`](./.agents/docs/PLAN-PROGRESS.md) | Wave-by-wave (Waves 1–5) progress tracker, commit ledger, subsystem status, and verification gate results. **Update whenever a major wave or milestone lands.** |
| [`.agents/docs/PLAN-COMMENTS.md`](./.agents/docs/PLAN-COMMENTS.md) | Chronological log of subtle bugs, security findings, and engineering lessons learned across Waves 1–5. **Open to avoid repeating solved pitfalls; append new non-obvious findings.** |
| [`.agents/docs/REVIEWER-FOUNDATION.md`](./.agents/docs/REVIEWER-FOUNDATION.md) | Adversarial security audit criteria & findings for Wave 1 (`mise.toml`, `go.mod`, `internal/logging`, `internal/config`, `api/v1alpha1`, hooks, `Dockerfile`, CI/release). **Open when modifying foundation/logging/config/hooks/CI.** |
| [`.agents/docs/REVIEWER-SEC.md`](./.agents/docs/REVIEWER-SEC.md) | Adversarial audit criteria & findings for Wave 2 security packages (`internal/admission`, `internal/attest`, `internal/identity`, `internal/peer`). **Open when modifying admission, JCS hashing, attestation, or `:8444` peer mesh.** |
| [`.agents/docs/REVIEWER-CORE.md`](./.agents/docs/REVIEWER-CORE.md) | Adversarial audit criteria & findings for Wave 2 policy, validation, LLM, human card, and 6 notifiers (`internal/policy`, `internal/validation`, `internal/review/*`). **Open when modifying policy rendering, guardrails, LLM, or notifiers.** |
| [`.agents/docs/REVIEWER-W3A.md`](./.agents/docs/REVIEWER-W3A.md) | Adversarial audit criteria & findings for Wave 3A (`internal/controller`, `internal/mcpserver`). **Open when modifying reconciler, sweeper, lifecycle revocation, or MCP server.** |
| [`.agents/docs/REVIEWER-FINAL.md`](./.agents/docs/REVIEWER-FINAL.md) | Adversarial audit criteria & findings for Wave 3B (`cmd/karinokagi`, `test/e2e`). **Open when modifying controller startup/shutdown wiring or E2E suites.** |
| [`.agents/docs/REVIEWER-W4.md`](./.agents/docs/REVIEWER-W4.md) | Adversarial audit criteria & findings for Wave 4 (OCI Helm chart `deploy/helm/`, `bjw-s-labs/common` schema composition, `README.md`, `.agents/docs/`). **Open when modifying Helm templates, `values.yaml`, schema scripts, or release workflows.** |
