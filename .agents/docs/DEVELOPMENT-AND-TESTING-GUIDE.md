# KariNoKagi — Development & Testing Guide

This guide gives developers and AI agents exact `mise` commands, safe recipes for extending every subsystem without violating security invariants, and a clear breakdown of all 4 test tiers.

---

## 1. `mise` Toolchain Cheat Sheet

`mise.toml` is the **sole** toolchain manager for local development, CI (`.github/workflows/ci.yaml` — reusable via `workflow_call`), the build abstraction (`.github/workflows/build.yaml`), and releases (`.github/workflows/release.yaml`, triggered only by `release: published`). Pinned versions: `go 1.27.5`, `golangci-lint 2.16.0`, `govulncheck 1.11.0`, `kind 0.33.0`, `kubectl 1.38.0`, `shellcheck 0.12.0`, `syft 1.58.0`, `cosign 3.1.7`, `helm 4.3.3`, `actionlint 1.7.12`.

| Task / Command | What It Runs | Notes |
| :--- | :--- | :--- |
| `mise trust && mise install` | Installs all 10 pinned tools | One-time bootstrap on a fresh machine |
| `mise run verify` | `go mod verify` | Verifies module checksums against `go.sum` |
| `mise exec -- go mod tidy -diff` | Checks `go.mod`/`go.sum` tidiness | Enforced in CI; fails if direct imports are marked `// indirect` |
| `mise run helm-prepare` | Idempotent `helm dependency build` + `build-schema.sh` | Automatically invoked via `depends = ["helm-prepare"]` by `test` and `e2e` |
| `mise run helm-lint` | `shellcheck build-schema.sh` → `helm dependency build` → `build-schema.sh` → `helm lint --strict` → `helm template` | Mandatory whenever touching `deploy/helm/**` |
| `mise run test` | `CGO_ENABLED=1 go test -race -shuffle=on ./...` | Runs all 16 Go packages (unit, VAP CEL, Helm rendering invariants) |
| `mise run lint` | `go vet ./...` + `golangci-lint run ./...` | Also run `mise exec -- golangci-lint run --build-tags=e2e ./test/e2e/...` and `mise exec -- golangci-lint run --build-tags=llmeval ./test/llmeval/...` when touching E2E or LLM eval |
| `mise run vulncheck` | `govulncheck ./...` | Must report `No vulnerabilities found.` |
| `mise run test-hooks` | `shellcheck deploy/hooks/*.sh` + `bash deploy/hooks/test_hooks.sh` + `bash deploy/hooks/test_hooks_part2.sh` | Runs all 27 multi-harness hook test suites (12 in `test_hooks.sh` + 15 in `test_hooks_part2.sh`, incl. Node TypeScript stripping for OpenCode) |
| `mise run build` | `CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/karinokagi ./cmd/karinokagi` | Reproducible static binary (`/bin/` is gitignored) |
| `mise run e2e` | `CGO_ENABLED=1 go test -tags=e2e -race -shuffle=on -count=1 -timeout=20m -v ./test/e2e/...` | Runs all active-active E2E suites incl. ADR 0018 deterministic human-gates & prompt-trust policy (`TestE2E_DeterministicHumanGatesAndPromptTrustPolicy_Cilium`), PQC TLS suites (`test/e2e/pqc_tls_test.go`), and `TestKindClusterE2E`/`TestKindProductionClusterE2E` (set `KIND_E2E=1` to require live `kind`) |
| `mise run lint-workflows` | `actionlint .github/workflows/*.yaml` | Static analysis of all GitHub Actions workflows (ADR 0014); run after ANY workflow change |

### Targeted Single-Package / Single-Test Invocation

```bash
# Run one package with race detector & shuffled order (always set CGO_ENABLED=1):
CGO_ENABLED=1 mise exec -- go test -race -shuffle=on -v ./internal/policy/...

# Run one test function:
CGO_ENABLED=1 mise exec -- go test -race -v -run TestHelmChartRenderingAndSecurityInvariants ./internal/admission/...

# Run offline dataset & harness integrity tests for test/llmeval (zero network):
CGO_ENABLED=1 mise exec -- go test -tags=llmeval -race -shuffle=on -count=1 -v ./test/llmeval/...
```

### Build & Release Flow (ADRs 0014–0015)

`.github/workflows/build.yaml` is the **single build abstraction** for every distributable artifact (deterministic multi-arch Go binaries + archives + SHA256SUMS + SPDX SBOMs, the multi-arch OCI image, and the OCI Helm chart). `.github/workflows/release.yaml` contains **zero build logic** — it only verifies, builds, signs, and publishes. Trigger matrix:

| Trigger | Workflow path | Build tag | Side effects |
| :--- | :--- | :--- | :--- |
| Push to `main` | `build.yaml` (direct) | `main` | ghcr image push `:main` + chart `<Chart.yaml ver>-main` floating prerelease (same-repo only) + artifact upload; **no signing** |
| Pull request | `build.yaml` (direct) | `pr-<N>` | same-repo → image `:pr-N` + chart `<ver>-pr-N`; fork PRs → build + artifacts only (read-only token, fail-closed gate); **no signing** |
| `release: published` | `release.yaml` → `ci.yaml` (verify) + `build.yaml` (`workflow_call`, caller passes `tag` only — the `push_image`/`push_chart` inputs were removed, ADR 0015) | Release tag (bare `0.0.1` or `v1.2.3`) | ghcr image semver tags + OCI chart push, keyless cosign sign/attest, `gh release upload --clobber` |

- **Migration note:** cut releases with `gh release create` (or the `gh-release` skill) — the `published` event is the single release trigger. The old `push: tags: v*.*.*` + in-workflow `gh release create` model is retired: **a tag pushed without a GitHub Release no longer publishes anything.**
- **Chart/tag version drift (release mode only):** in release mode the chart version defaults to the tag minus `v`; a mismatch with `deploy/helm/Chart.yaml` emits a non-fatal `::warning::` — bump `Chart.yaml` in the release commit (ADR 0014 release hygiene). Direct mode intentionally diverges from `Chart.yaml` via the floating prerelease suffix `<ver>-<build_tag>` — no warning (ADR 0015).
- **Dev-tag artifacts are unsigned:** `main`/`pr-<N>` images and floating chart versions are produced by the signing-incapable `build.yaml` (zero `id-token`/`attestations` scopes, zero cosign steps) and must not be trusted for production; releases remain the verified path (ADR 0015).
- **`e2e-kind.yaml` is deliberately OUTSIDE the abstraction:** its local `docker build -t karinokagi:e2e` is a single-arch, unpublished, unsigned test fixture for an ephemeral kind cluster — not a distributable artifact — and must never gain registry or release side effects.

---

## 2. Safe Extension Recipes

### 2.1 Adding or Modifying a Configuration Option

1. **Go Config (`internal/config/config.go`):**
   - Add the field to `Config` with an `env:"..."` tag (`envSeparator:","` for slices). **Wrap any credential in `logging.Secret`**, never `string`.
   - Set a fail-closed default in `DefaultConfig()`, bind the matching CLI flag in `bindAndParseFlags()` (using `fs.Var(&cfg.MySecret, ...)` for secrets), and add fail-closed checks in `Validate()`.
   - Verify `Config.LogValue()` redacts it if it is a secret (`TestConfigLogValueRedactsAllSecrets`).
2. **Helm Chart (`deploy/helm/`):**
   - Add the structured setting to `deploy/helm/values.yaml` (if it is a secret, do **NOT** add it to `values.yaml` — document its env key under `karinokagi.existingSecret` instead!).
   - Add its JSON Schema constraint to `deploy/helm/values.karinokagi.schema.json` (never edit the generated `values.schema.json` directly).
   - Map it to the container env var in `deploy/helm/templates/common.yaml`. **Watch out for `int64` slices:** YAML numbers unmarshal as `float64`; format numeric elements with `printf "%d" (int64 $v)` and allow `oneOf: [integer, string]` in the schema (as done for `TELEGRAM_ALLOWED_USER_IDS`).
   - If the value may contain Go template-like syntax (e.g., `{{ ... }}` in prompts/presets), add its path to `global.templateEvaluation.excludePaths` in `values.yaml`.
3. **Tests & Gates:** Add unit tests in `internal/config/config_test.go` and a Helm rendering assertion in `internal/admission/vap_cel_test.go`, then run `mise run helm-lint` and `mise run test`.

### 2.2 Adding or Modifying a Policy Backend Rule

1. **Shared invariants first (`internal/policy/policy.go`):**
   - Always call `validateRenderInput(nar)` (which invokes `ValidateLabelSelector` rejecting `io.cilium.*`, `io.kubernetes.pod.*`, and `:` keys).
   - Always pass target namespace selectors through `hardenedNamespaceSelector(cfg, target.NamespaceSelector)` so `NotIn` `EffectiveBlockedTargetNamespaces()` is enforced in the data plane.
   - Always deduplicate FQDNs (`dedupNormalizedHostnames`), CIDRs (`dedupCanonicalCIDRs`), and ports (`dedupPorts`) so Kubernetes `+listType=set` fields never reject rendered policies.
   - Use `PolicyName(nar)` (64-bit hash suffix), `PolicyLabels(cfg, nar)` (always includes `app.kubernetes.io/managed-by: karinokagi`), and `BuildOwnerReferences(nar)` (single controller `OwnerReference` with `BlockOwnerDeletion: false` for namespaced policies only; empty when `nar.UID == ""` for `DryRunAll`).
2. **Cilium-specific rules (`internal/policy/cilium.go`):**
   - Prefix Kubernetes pod/namespace selector keys with `labels.LabelSourceK8sKeyPrefix` (`k8s:`).
   - Always run `cnp.Spec.DeepCopy().Sanitize()` before returning.
3. **Tests:** Update `internal/policy/policy_test.go` (including idempotency and upstream `Sanitize()`/`Parse()` checks) and run `mise run test`.

### 2.3 Adding a Deterministic Validation Guardrail

1. Add default blocklist entries or thresholds in `internal/config/config.go` (`DefaultBlockedCIDRs`, `DefaultBlockedFQDNPatterns`, `IsCIDRBlocked`). **Never** put `0.0.0.0/0` or `::/0` in `DefaultBlockedCIDRs()` (it breaks CGNAT `100.64.0.0/10` and public egress).
2. Enforce the check in the correct stage of `internal/validation/validator.go` (`StageCapability` → `StageSyntax` → `StageBlocklist` → `StageTargetPods` → `StageDryRun`). Keep `ErrFQDNNotSupportedMessage` verbatim for Stage 1.
3. Add positive + negative cases in `internal/validation/validator_test.go` and `internal/config/config_test.go`.

### 2.4 Adding or Modifying an MCP Tool

1. Register/validate the exact tool name in `internal/attest/canonical.go` (`NormalizeToolName`) — remember `user_prompt` is allowed **only** on `request_network_access`.
2. Update the tool allowlist regex in `deploy/hooks/karinokagi-hook.sh` (`KARINOKAGI_TOOL_REGEX`) and its tests in `deploy/hooks/test_hooks.sh`.
3. Define the JSON Schema in `internal/mcpserver/schemas.go`, add exact case-sensitive key allowlisting in `internal/mcpserver/strict_json.go`, and register the handler in `internal/mcpserver/server.go`:
   - Pass **verbatim** `req.Params.Arguments` to `s.resolveCaller(...)` BEFORE decoding into Go structs.
   - Decode strictly via `decodeStrictJSONObject[T](...)`.
   - Scope all reads/writes strictly to `caller.Namespace` and `caller.PodUID`.
4. Add unit tests in `internal/mcpserver/mcpserver_test.go` (including duplicate-key and case-folded-key smuggling tests).

### 2.5 Adding a Notification Channel

1. Add non-secret routing/allowlist config + `logging.Secret` token fields in `internal/config/config.go` with fail-closed completeness checks in `Validate()`, update `HasHumanNotifier()`, and wire Helm `values.yaml` + `values.karinokagi.schema.json` + `templates/common.yaml` (secrets via `existingSecret` only).
2. Implement `Provider` (and optionally `UpdatableProvider` / `ConsumerProvider`) in `internal/review/notifier/<channel>.go`:
   - Use `newNoRedirectHTTPClient` for RPCs and `cloneClientForLongPoll` (`Timeout: 0`) for any long-poll stream.
   - **Never** include `user_prompt` in outbound alerts; **never** post capability `ReviewCardURL`s into shared rooms where non-allowlisted users can click them.
   - Enforce strict allowlists (users/roles/channel/chat) and scrub any error containing tokens or URLs (`*url.Error`).
3. Register the provider in `NewDispatcherFromConfig` (`internal/review/notifier/notifier.go`) and add full unit tests in `internal/review/notifier/`.

### 2.6 Updating Helm Values & Offline Schema (`GHSA-93vf-7wpc-3qjq`)

1. Edit `deploy/helm/values.yaml` and `deploy/helm/values.karinokagi.schema.json` (tracked in git).
2. Run `mise run helm-lint`. This executes `deploy/helm/scripts/build-schema.sh`, which:
   - Extracts `common/values.schema.json` from the `Chart.lock`-verified `deploy/helm/charts/common-5.5.2.tgz`.
   - Asserts the vendored `$id` matches `.allOf[0]."$ref"` verbatim.
   - Rewrites `allOf` to `#/$defs/common` and writes `deploy/helm/values.schema.json` with mode `0644`.
   - Runs `helm lint --strict` and `helm template`.
3. Note that `deploy/helm/charts/*.tgz` and generated `deploy/helm/values.schema.json` are `.gitignore`d; `.helmignore` excludes `scripts/` and `values.karinokagi.schema.json` so packaged OCI charts ship only the self-contained offline `values.schema.json`.
4. Always update `TestHelmChartRenderingAndSecurityInvariants` (`internal/admission/vap_cel_test.go`) when adding security-relevant templates or values.

### 2.7 Adding or Modifying a Harness Hook

1. Keep **all** security-critical logic (session ID validation, `0700`/`0600` prompt staging, symlink/dir checks, `_attestation_id` pre-set rejection, fd-3 token passing, fail-closed exit `2`) centralized in `deploy/hooks/karinokagi-hook.sh`.
2. Keep individual harness configs (`claude-code.settings.json`, `qwen-code.settings.json`, `codex.hooks.json`, `deepseek-harness.hooks.json`, `hermes_plugin.py`, `opencode-plugin.ts`) thin wrappers delegating to `karinokagi-hook.sh`.
3. Add test cases to `deploy/hooks/test_hooks.sh` (or `test_hooks_part2.sh`) and run `mise run test-hooks`.
4. **`karinokagi-hook.sh` requires bash ≥ 4.4** (`shopt -s inherit_errexit`, added in bash 4.4, is load-bearing for fail-closed error propagation in subshells). macOS ships `/bin/bash` 3.2 and `mise.toml` cannot install bash (no core plugin, no aqua/ubi backend; `asdf:bash` is an unvetted community plugin), so macOS hosts must provide bash ≥ 4.4 outside mise (e.g. `brew install bash`, latest 5.3) and ensure it precedes `/bin` on `PATH` when running hook tests. CI (`ubuntu-latest`, bash 5.x) is unaffected.

---

## 3. The 4 Test Tiers

| Tier | Command | What It Exercises | Key Files |
| :--- | :--- | :--- | :--- |
| **Tier 1: Package Unit Tests** | `mise run test` (`go test -race -shuffle=on ./...`) | All 16 Go packages with `-race` and randomized test order (`-shuffle=on`): config, closure secret redaction, CRD invariants, unified `internal/jsonstrict` (incl. `PreserveNumbers`), admission mutator & strict JSON, JCS/stores, peer TLS/auth/SSRF incl. the CNSA 2.0 policy tests (`internal/peer/tls_cnsa_test.go`: `TestPeerTLSConfigCNSA20Shape`, `TestPeerHandshakeMLDSA87DefaultPolicySucceeds`, `TestPeerHandshakeRejectsNonMLDSA87ByDefault`, `TestPeerHandshakeRelaxedPolicyP521Only`, `TestPeerCertReloaderFailsClosedOnMissingFiles` — real `crypto/mldsa` ML-DSA-87 handshakes against P-521/P-256 negatives), all 3 policy backends, 5-stage validator, LLM reviewer, human coordinator/card, all 6 notifiers, reconciler/lifecycle/sweeper, MCP server, `cmd/karinokagi` wiring. Plus offline `test/llmeval` dataset & harness integrity (`CGO_ENABLED=1 mise exec -- go test -tags=llmeval -race -shuffle=on -count=1 -v ./test/llmeval/...`: `TestAdversarialDatasetIntegrity` + opt-in pinned-model `TestPinnedModelAdversarialEvaluation`). | `**/*_test.go` across all 16 packages + `test/llmeval/` |
| **Tier 2: Real K8s CEL VAP & Helm Rendering Invariants** | Included in `mise run test` | Renders `deploy/helm` via real `helm template` and compiles/evaluates all 5 `ValidatingAdmissionPolicy` CEL rules using upstream `k8s.io/apiserver/pkg/cel/environment` (matching `kube-apiserver` semantics), plus verifies `values.schema.json` rejects invalid `karinokagi.*` AND invalid `bjw-s-labs/common` fields, checks `TELEGRAM_ALLOWED_USER_IDS` `-f` YAML int64 rendering, checks `serviceAccount.forceRename` RBAC sync, and (ADR 0013) asserts the two isolated split-PKI chains render ML-DSA-87 by default with `rotationPolicy: Always`, no `key encipherment`, no `signatureAlgorithm`/`encoding` for MLDSA, `inject-ca-from` pointing strictly at `<fullname>-webhook-root-ca`, and `TestHelmChartWebhookLegacyECDSAOverride` proving `--set karinokagi.tls.webhook.algorithm=ECDSA --set karinokagi.tls.webhook.size=521` flips ONLY the webhook chain while the peer chain stays ML-DSA-87. | `internal/admission/vap_cel_test.go` (`TestHelmChartRenderingAndSecurityInvariants`, `TestHelmChartWebhookLegacyECDSAOverride`) |
| **Tier 3: Multi-Harness Hook & 2-Replica Active-Active E2E** | `mise run test-hooks` + `mise run e2e` | 27 multi-harness hook test suites (12 in `test_hooks.sh` + 15 in `test_hooks_part2.sh` + `shellcheck`, incl. live Node execution of `opencode-plugin.ts`; requires **bash ≥ 4.4** — see troubleshooting). `test/e2e/active_active_e2e_test.go` boots **2 real Active-Active KariNoKagi replicas** with a real isolated 2-tier **ML-DSA-87** DNS-SAN-only CNSA 2.0 TLS 1.3 `:8444` peer mesh (ephemeral PKI generated with `crypto/mldsa`, webhook serving cert parameterized for ML-DSA-87 default and ECDSA P-521/P-256 legacy variants), real `karinokagi-hook.sh` execution, `mcpserver.WithPollInterval(time.Hour)` (proving every cross-replica wakeup is event-driven via `ClientNARWatcher.Notify`), mock Discord Gateway WS + LLM + webhook + ntfy, ADR 0018 deterministic `REQUIRE_HUMAN_*` gates and `PROMPT_TRUST_MIN_FOR_AUTO_ALLOW=verified` escalation (`TestE2E_DeterministicHumanGatesAndPromptTrustPolicy_Cilium`), and non-empty `AssertNoSecretOrPromptLeakage`. `test/e2e/pqc_tls_test.go` adds `TestE2E_WebhookServesBothAlgorithms` (webhook serves ML-DSA-87 AND ECDSA P-521), `TestE2E_PeerMeshFailsClosedOnNonMLDSA87` (negative: default policy rejects non-ML-DSA-87), and `TestE2E_PeerMeshRelaxedPolicyP521Only` (relaxed policy accepts P-521, rejects everything else). | `deploy/hooks/test_hooks.sh`, `deploy/hooks/test_hooks_part2.sh`, `test/e2e/harness_test.go`, `test/e2e/active_active_e2e_test.go`, `test/e2e/pqc_tls_test.go` |
| **Tier 4: Live `kind` Kubernetes Cluster E2E** | `KIND_E2E=1 mise run e2e` | Boots an ephemeral `kind` cluster (`kind v0.33.0`) pinned to **Kubernetes 1.38.0** node image `gcr.io/k8s-staging-kind/node:v1.38.0@sha256:d9355c0e...` (`test/e2e/kind-config.yaml` — the upstream image kind `main` itself pins; **`kindest/node` has NOT published a v1.38.x tag to Docker Hub as of 2026-12-30** — latest published is `v1.37.0` — there is a TODO in `kind-config.yaml` to switch to the published `kindest/node:v1.38.x` tag once available), applies the real CRD (`deploy/helm/crds/`) and Helm-rendered VAP, and tests real `kube-apiserver` Pod `CREATE`/`UPDATE`/`pods/status` CEL denial (incl. ML-DSA-87 webhook CA injection), real projected ServiceAccount `TokenRequest` + `TokenReview`, and real `NARReconciler` + `LifecycleManager` `NetworkPolicy` creation/deletion. **Local runs require cert-manager v1.22+ installed with `MLDSAPrivateKeys=true` on BOTH the controller (`featureGates=MLDSAPrivateKeys=true`) and webhook (`webhook.featureGates=MLDSAPrivateKeys=true`)** — without the gate the split-PKI `Certificate`s never become Ready and the fail-closed KariNoKagi Deployment never starts (mirror `.github/workflows/e2e-kind.yaml`). | `test/e2e/kind_cluster_e2e_test.go` (`TestKindClusterE2E`), `test/e2e/kind_production_e2e_test.go` (`TestKindProductionClusterE2E`, `KIND_PROD_E2E=1`), `test/e2e/kind-config.yaml`, `.github/workflows/e2e-kind.yaml` |

---

## 4. Troubleshooting Tips (Especially for Local Models & Sandboxed Environments)

- **`go test -race` fails with `requires cgo`:** Always run via `mise run test` or `mise run e2e` (which set `CGO_ENABLED=1`), or prefix ad-hoc commands with `CGO_ENABLED=1 mise exec -- go test -race ...`.
- **Fresh checkout fails Helm tests (`values.schema.json` or `common-5.5.2.tgz` missing):** Run `mise run helm-prepare` (automatically executed by `mise run test`, `mise run e2e`, and `mise run helm-lint`).
- **`go mod tidy -diff` fails after importing an already-pinned indirect dep:** Run `mise exec -- go mod tidy` and verify `git diff go.sum` is empty before committing.
- **`TestKindClusterE2E` skips inside a nested-cgroup VM/container:** Inside sandboxed Linux VMs with nested cgroup2 restrictions, `kind`'s `kubelet` cannot start static pods; `TestKindClusterE2E` cleans up its container (`docker ps -a` stays empty) and skips cleanly unless `KIND_E2E=1` is set (which fails hard, as required in full Linux CI runners).
- **Helm lint fails with external `$ref` error:** You edited `values.schema.json` directly or skipped `build-schema.sh`. Always edit `deploy/helm/values.karinokagi.schema.json` and run `mise run helm-lint`.
- **`golangci-lint` misses `test/e2e` files:** Because `test/e2e/*.go` uses `//go:build e2e`, always lint E2E changes explicitly with `mise exec -- golangci-lint run --build-tags=e2e ./test/e2e/...`.
- **`mise run test-hooks` or `TestE2E_HarnessHookScriptCrossReplicaIntegration` fails with `shopt: inherit_errexit: invalid shell option name`:** Your `bash` is 3.2 (macOS `/bin/bash`). The hook script requires bash ≥ 4.4. `mise` has no bash backend (verified: not in the mise tool registry, no aqua/ubi package; `asdf:bash` is an uninstalled community plugin), so install bash ≥ 4.4 outside mise (e.g. `brew install bash` — latest is 5.3) and make sure it wins on `PATH` (`which bash`). CI is unaffected (ubuntu ships bash 5.x). Do NOT weaken `shopt -s inherit_errexit` in `karinokagi-hook.sh` — it is a fail-closed correctness feature.
- **Local `KIND_E2E=1` run stalls with Certificates never Ready / Deployment never starts:** Your cluster's cert-manager is older than v1.22 or missing the `MLDSAPrivateKeys` feature gate. Install cert-manager v1.22+ with `--set featureGates=MLDSAPrivateKeys=true --set webhook.featureGates=MLDSAPrivateKeys=true` (BOTH components) exactly as `.github/workflows/e2e-kind.yaml` does.
- **`kind create cluster` fails to pull the node image:** `test/e2e/kind-config.yaml` pins `gcr.io/k8s-staging-kind/node:v1.38.0@sha256:d9355c0e...` (K8s 1.38 baseline, ADR 0013) because `kindest/node` has not published a v1.38.x tag (re-verified 2026-12-30: Docker Hub latest is `v1.37.0`). The staging image is publicly pullable (anonymous). Once `kindest/node:v1.38.x` ships, follow the TODO in `kind-config.yaml` to switch the pin back (keeping the digest) and remove the staging-registry dependency.
