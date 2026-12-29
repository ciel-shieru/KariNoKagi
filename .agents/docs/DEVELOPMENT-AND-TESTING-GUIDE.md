# KariNoKagi — Development & Testing Guide

This guide gives developers and AI agents exact `mise` commands, safe recipes for extending every subsystem without violating security invariants, and a clear breakdown of all 4 test tiers.

---

## 1. `mise` Toolchain Cheat Sheet

`mise.toml` is the **sole** toolchain manager for local development, CI (`.github/workflows/ci.yaml`), and releases (`.github/workflows/release.yaml`). Pinned versions: `go 1.27.5`, `golangci-lint 2.16.0`, `govulncheck 1.11.0`, `kind 0.33.0`, `kubectl 1.38.0`, `shellcheck 0.12.0`, `syft 1.58.0`, `cosign 3.1.7`, `helm 4.3.3`.

| Task / Command | What It Runs | Notes |
| :--- | :--- | :--- |
| `mise trust && mise install` | Installs all 9 pinned tools | One-time bootstrap on a fresh machine |
| `mise run verify` | `go mod verify` | Verifies module checksums against `go.sum` |
| `mise exec -- go mod tidy -diff` | Checks `go.mod`/`go.sum` tidiness | Enforced in CI; fails if direct imports are marked `// indirect` |
| `mise run helm-prepare` | Idempotent `helm dependency build` + `build-schema.sh` | Automatically invoked via `depends = ["helm-prepare"]` by `test` and `e2e` |
| `mise run helm-lint` | `shellcheck build-schema.sh` → `helm dependency build` → `build-schema.sh` → `helm lint --strict` → `helm template` | Mandatory whenever touching `deploy/helm/**` |
| `mise run test` | `CGO_ENABLED=1 go test -race -shuffle=on ./...` | Runs all 15 Go packages (unit, VAP CEL, Helm rendering invariants) |
| `mise run lint` | `go vet ./...` + `golangci-lint run ./...` | Also run `mise exec -- golangci-lint run --build-tags=e2e ./test/e2e/...` when touching E2E |
| `mise run vulncheck` | `govulncheck ./...` | Must report `No vulnerabilities found.` |
| `mise run test-hooks` | `shellcheck deploy/hooks/*.sh` + `bash deploy/hooks/test_hooks.sh` | Runs all 12 multi-harness hook test suites (incl. Node TypeScript stripping for OpenCode) |
| `mise run build` | `CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/karinokagi ./cmd/karinokagi` | Reproducible static binary (`/bin/` is gitignored) |
| `mise run e2e` | `CGO_ENABLED=1 go test -tags=e2e -race -shuffle=on -count=1 -timeout=20m -v ./test/e2e/...` | Runs 5 active-active E2E suites + `TestKindClusterE2E` (set `KIND_E2E=1` to require live `kind`) |

### Targeted Single-Package / Single-Test Invocation

```bash
# Run one package with race detector & shuffled order (always set CGO_ENABLED=1):
CGO_ENABLED=1 mise exec -- go test -race -shuffle=on -v ./internal/policy/...

# Run one test function:
CGO_ENABLED=1 mise exec -- go test -race -v -run TestHelmChartRenderingAndSecurityInvariants ./internal/admission/...
```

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
3. Add test cases to `deploy/hooks/test_hooks.sh` and run `mise run test-hooks`.

---

## 3. The 4 Test Tiers

| Tier | Command | What It Exercises | Key Files |
| :--- | :--- | :--- | :--- |
| **Tier 1: Package Unit Tests** | `mise run test` (`go test -race -shuffle=on ./...`) | All 15 Go packages with `-race` and randomized test order (`-shuffle=on`): config, closure secret redaction, CRD invariants, admission mutator & strict JSON, JCS/stores, peer TLS/auth/SSRF, all 3 policy backends, 5-stage validator, LLM reviewer, human coordinator/card, all 6 notifiers, reconciler/lifecycle/sweeper, MCP server, `cmd/karinokagi` wiring. | `**/*_test.go` across all 15 packages |
| **Tier 2: Real K8s CEL VAP & Helm Rendering Invariants** | Included in `mise run test` | Renders `deploy/helm` via real `helm template` and compiles/evaluates all 5 `ValidatingAdmissionPolicy` CEL rules using upstream `k8s.io/apiserver/pkg/cel/environment` (matching `kube-apiserver` semantics), plus verifies `values.schema.json` rejects invalid `karinokagi.*` AND invalid `bjw-s-labs/common` fields, checks `TELEGRAM_ALLOWED_USER_IDS` `-f` YAML int64 rendering, and checks `serviceAccount.forceRename` RBAC sync. | `internal/admission/vap_cel_test.go` |
| **Tier 3: Multi-Harness Hook & 2-Replica Active-Active E2E** | `mise run test-hooks` + `mise run e2e` | `test_hooks.sh` (12 suites + `shellcheck`, incl. live Node execution of `opencode-plugin.ts`). `test/e2e/active_active_e2e_test.go` boots **2 real Active-Active KariNoKagi replicas** with real 2-tier ECDSA P-256 DNS-SAN-only TLS 1.3 `:8444` peer mesh, real `karinokagi-hook.sh` execution, `mcpserver.WithPollInterval(time.Hour)` (proving every cross-replica wakeup is event-driven via `ClientNARWatcher.Notify`), mock Discord Gateway WS + LLM + webhook + ntfy, and non-empty `AssertNoSecretOrPromptLeakage`. | `deploy/hooks/test_hooks.sh`, `test/e2e/harness_test.go`, `test/e2e/active_active_e2e_test.go` |
| **Tier 4: Live `kind` Kubernetes Cluster E2E** | `KIND_E2E=1 mise run e2e` | Boots an ephemeral `kind` cluster (`kind v0.33.0`), applies the real CRD (`deploy/helm/crds/`) and Helm-rendered VAP, and tests real `kube-apiserver` Pod `CREATE`/`UPDATE`/`pods/status` CEL denial, real projected ServiceAccount `TokenRequest` + `TokenReview`, and real `NARReconciler` + `LifecycleManager` `NetworkPolicy` creation/deletion. | `test/e2e/kind_cluster_e2e_test.go` (`TestKindClusterE2E`) |

---

## 4. Troubleshooting Tips (Especially for Local Models & Sandboxed Environments)

- **`go test -race` fails with `requires cgo`:** Always run via `mise run test` or `mise run e2e` (which set `CGO_ENABLED=1`), or prefix ad-hoc commands with `CGO_ENABLED=1 mise exec -- go test -race ...`.
- **Fresh checkout fails Helm tests (`values.schema.json` or `common-5.5.2.tgz` missing):** Run `mise run helm-prepare` (automatically executed by `mise run test`, `mise run e2e`, and `mise run helm-lint`).
- **`go mod tidy -diff` fails after importing an already-pinned indirect dep:** Run `mise exec -- go mod tidy` and verify `git diff go.sum` is empty before committing.
- **`TestKindClusterE2E` skips inside a nested-cgroup VM/container:** Inside sandboxed Linux VMs with nested cgroup2 restrictions, `kind`'s `kubelet` cannot start static pods; `TestKindClusterE2E` cleans up its container (`docker ps -a` stays empty) and skips cleanly unless `KIND_E2E=1` is set (which fails hard, as required in full Linux CI runners).
- **Helm lint fails with external `$ref` error:** You edited `values.schema.json` directly or skipped `build-schema.sh`. Always edit `deploy/helm/values.karinokagi.schema.json` and run `mise run helm-lint`.
- **`golangci-lint` misses `test/e2e` files:** Because `test/e2e/*.go` uses `//go:build e2e`, always lint E2E changes explicitly with `mise exec -- golangci-lint run --build-tags=e2e ./test/e2e/...`.
