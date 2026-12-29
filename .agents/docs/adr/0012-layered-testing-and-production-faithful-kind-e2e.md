# ADR 0012: Layered Testing & Production-Faithful `kind` E2E

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §11, [`REVIEWER-FINAL.md`](../REVIEWER-FINAL.md), [`REVIEWER-W4.md`](../REVIEWER-W4.md), [`PLAN-COMMENTS.md`](../PLAN-COMMENTS.md) §10, [`DEVELOPMENT-AND-TESTING-GUIDE.md`](../DEVELOPMENT-AND-TESTING-GUIDE.md)

## Context

KariNoKagi enforces security invariants across Kubernetes CEL admission, multi-replica TLS 1.3 peer RPCs, shell/Python/TypeScript agent hooks, Streamable-HTTP MCP, Helm templates/JSON Schema, and live Kubernetes `TokenReview` + `NetworkPolicy` reconciliation. Relying only on mocked unit tests misses cross-replica race conditions, CEL compilation bugs, Helm template regressions, and hook shell errors; conversely, running every test against a full `kind` cluster is slow and fails inside nested-cgroup Linux sandboxes where `kubelet` cannot boot static pods.

## Decision

Adopt a **4-tier layered testing strategy** orchestrated exclusively via `mise.toml` with `-race -shuffle=on` enabled on all Go suites (`CGO_ENABLED=1` explicitly pinned in `mise.toml` so ambient `CGO_ENABLED=0` never breaks `-race`):

1. **Tier 1 — Fast Race-Detected Unit Tests (`mise run test`):**
   - Covers all 15 Go packages (`go test -race -shuffle=on ./...`), verifying deterministic unit behavior, fail-closed error paths, concurrency safety, and reflection-proof redaction.
2. **Tier 2 — Real Kubernetes CEL & Helm Rendering Invariants (`internal/admission/vap_cel_test.go`, included in `mise run test`):**
   - Invokes real `helm template` on `deploy/helm` (prepared idempotently by `[tasks.helm-prepare]`) and compiles + evaluates all 5 `ValidatingAdmissionPolicy` CEL rules directly through upstream `k8s.io/apiserver/pkg/cel/environment` (matching real `kube-apiserver` CEL semantics for `pods` `CREATE`/`UPDATE` and `pods/status` + `pods/ephemeralcontainers` `UPDATE`).
   - Validates `TestHelmChartRenderingAndSecurityInvariants`: checks all 4 admission layers, 2-tier ECDSA PKI, RBAC `serviceAccount.forceRename` synchronization, `TELEGRAM_ALLOWED_USER_IDS` YAML `-f` `int64` rendering, `main`/`peer` Service ports, and negative schema tests rejecting invalid fields in **both** `karinokagi.*` and `bjw-s-labs/common`.
3. **Tier 3 — Multi-Harness Hook Suite & 2-Replica Active-Active E2E (`mise run test-hooks` + `mise run e2e`):**
   - `deploy/hooks/test_hooks.sh` runs `shellcheck` + 12 functional suites across bash, Python (`hermes_plugin.py`), and Node `--experimental-strip-types` (`opencode-plugin.ts`), verifying `0700`/`0600` prompt staging, symlink/traversal rejection, fd-3 Bearer token isolation, pre-set `_attestation_id` fail-close, and prompt shredding.
   - `test/e2e/active_active_e2e_test.go` (`//go:build e2e`) boots **2 real Active-Active KariNoKagi replicas** backed by a real 2-tier ECDSA P-256 DNS-SAN-only TLS 1.3 `:8444` peer mesh, real `deploy/hooks/karinokagi-hook.sh` execution, and deterministic mock LLM / Discord Gateway WS / webhook / ntfy servers.
   - **Event-driven wakeup proof:** `test/e2e/harness_test.go` configures `mcpserver.WithPollInterval(time.Hour)` so every cross-replica human-review and policy-applied `/mcp` wakeup is mathematically proven to come from `ClientNARWatcher.Notify` (informer events) rather than polling masks.
   - Every E2E test calls non-empty `AssertNoSecretOrPromptLeakage(...)` over captured structured JSON logs and outbound webhook/ntfy/Discord payloads, and tears down `appServer`/`webhookServer` before `peerHTTP` to ensure race-free shutdown.
4. **Tier 4 — Live `kind` Kubernetes Cluster E2E (`test/e2e/kind_cluster_e2e_test.go`, `KIND_E2E=1 mise run e2e`):**
   - Provisions a real ephemeral `kind` cluster (`kind v0.33.0`), applies `deploy/helm/crds/karinokagi.jjgadgets.tech_networkaccessrequests.yaml` and the Helm-rendered VAP, and tests live `kube-apiserver` CRD OpenAPI + CEL validation, real VAP enforcement on `CREATE`/`UPDATE`/`pods/status`, real projected ServiceAccount `TokenRequest` + `TokenReview`, and real `NARReconciler` + `LifecycleManager` `NetworkPolicy` lifecycle.
   - **Strict sandbox vs. CI contract:** Fails hard when `KIND_E2E=1` is set (full Linux CI runners); when `KIND_E2E` is unset and nested VM cgroup2 restrictions prevent `kind`'s `kubelet` from booting, cleans up the cluster unconditionally (`kind delete cluster`, leaving `docker ps -a` empty) and skips cleanly so developers in nested VMs still get full Tier 1–3 coverage.

## Alternatives Considered

- **Mocking CEL with string-matching regex tests:** Misses real CEL type/nil-safety errors (`has(object.metadata.labels)` bugs) that `k8s.io/apiserver/pkg/cel/environment` catches immediately.
- **Short poll interval (e.g., `50ms`) in Active-Active E2E:** Masks broken informer-to-`ClientNARWatcher.Notify` cross-replica wakeup wiring; `WithPollInterval(time.Hour)` turns any missing event wakeup into an immediate deterministic failure.
- **Always failing `TestKindClusterE2E` even without `KIND_E2E=1`:** Blocks `mise run e2e` in nested-cgroup developer sandboxes while adding zero CI safety (CI explicitly sets `KIND_E2E=1`).

## Security & Operational Consequences

- **Positive:** High-confidence verification across every security boundary (CEL, TLS 1.3 rotation, cross-replica hash collision, hook scripts, Helm schema, secret/prompt non-leakage) in ~80 seconds total locally, plus full live `kube-apiserver` verification on `kind`-capable hosts.
- **Trade-offs:** Developers modifying `test/e2e/` must also run `mise exec -- golangci-lint run --build-tags=e2e ./test/e2e/...` because `//go:build e2e` files are excluded from default `golangci-lint run ./...`.

## Implementation References

- `mise.toml` (`[tasks.test]`, `[tasks.test-hooks]`, `[tasks.helm-lint]`, `[tasks.e2e]`)
- `internal/admission/vap_cel_test.go`, `deploy/hooks/test_hooks.sh`
- `test/e2e/harness_test.go` (`WithPollInterval(time.Hour)`, `AssertNoSecretOrPromptLeakage`)
- `test/e2e/active_active_e2e_test.go`, `test/e2e/kind_cluster_e2e_test.go` (`TestKindClusterE2E`)
