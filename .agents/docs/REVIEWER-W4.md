# Reviewer Record — `reviewer-w4`

| | |
| :--- | :--- |
| **Role** | Independent, adversarial security, Helm/Kubernetes, and documentation reviewer (`gemini-4-neon-high`), read-only on the repository |
| **Wave** | Wave 4: OCI Helm chart migration (`bjw-s-labs/common` `5.5.2`), Kustomize removal, user-facing `README.md`, `.agents/docs/` relocation & ADRs, and final repository-wide release gate |
| **Workers audited** | `plan-docs` (`go.mod`, `.agents/docs/**`), `user-readme` (`README.md`), `helm-chart` (`mise.toml`, `deploy/helm/**`, removal of `deploy/base/**` & `deploy/crds/**`, test & workflow updates) |
| **Overall status** | **Wave 4 complete.** All 3 workers 100% **approved** (`726914b`, `45b9c74`, `1aac0e0`, `96bebce`) and full repo-wide verification gate green (`#94`) |
| **Related docs** | [`PLAN.md`](./PLAN.md), [`PLAN-PROGRESS.md`](./PLAN-PROGRESS.md), [`PLAN-COMMENTS.md`](./PLAN-COMMENTS.md), [`REVIEWER-FOUNDATION.md`](./REVIEWER-FOUNDATION.md), [`REVIEWER-SEC.md`](./REVIEWER-SEC.md), [`REVIEWER-CORE.md`](./REVIEWER-CORE.md), [`REVIEWER-W3A.md`](./REVIEWER-W3A.md), [`REVIEWER-FINAL.md`](./REVIEWER-FINAL.md), [`adr/README.md`](./adr/README.md) |

---

## Section 1: Review Charter, Criteria, and What to Look For

This reviewer audits **deployment packaging, supply-chain attestation, user documentation, and architectural records**—ensuring that migrating raw manifests into a library-backed Helm chart preserves every single security control, fails closed on misconfiguration, and stays 100% truthful across docs and CI/release pipelines.

### 1.1 Helm chart security parity & `bjw-s-labs/common` library integration

- **Zero security regression across migration.** Inspect rendered `helm template` output line-by-line against every baseline invariant:
  - All 4 admission layers intact (`MutatingWebhookConfiguration` with `failurePolicy: Fail`, `reinvocationPolicy: Never`, `sideEffects: None`, `enabled`/`enrolled` selectors, `/mutate-pod`; cluster-wide `ValidatingAdmissionPolicy` + `Binding` covering `pods` `CREATE`/`UPDATE` plus `pods/status` & `pods/ephemeralcontainers` `UPDATE` and all 5 nil-safe CEL rules).
  - 2-tier ECDSA P-256 `cert-manager` PKI (DNS SANs only, zero IP SANs, RFC 5480 compliant key usages).
  - Least-privilege RBAC (zero `aggregate-to-view`/`edit`, zero cluster-wide `secrets`), with `ServiceAccount` naming helpers staying synchronized across `ServiceAccount`, `Deployment`, `ClusterRoleBinding`, and `RoleBinding` even under `serviceAccount.*.forceRename` or `nameOverride`.
  - HA `replicas: 2`, `RollingUpdate` (`maxUnavailable: 0`), `podAntiAffinity`/`topologySpreadConstraints`, `PodDisruptionBudget` (`minAvailable: 1`), rootless `65532:65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, downward API `POD_NAMESPACE`, projected peer SA token (`aud: karinokagi.jjgadgets.tech`), and `ClusterIP` (`:8080`, `:443->8443`) + headless peer (`:8444`) Services.
  - Zero plaintext credentials in `values.yaml` (all secrets sourced via `existingSecret`).
- **Go template numeric & YAML pitfalls.** YAML unmarshals large integers as `float64`; `printf "%v"` switches to scientific notation (`1.23456789e+08`) at `>= 1e6`, which breaks Go `[]int64` env parsing (e.g., `TELEGRAM_ALLOWED_USER_IDS`). Always preserve string IDs or format integers with `printf "%d" (int64 ...)` and allow `oneOf: [integer, string]` in JSON Schema for 64-bit precision.
- **Schema composition under Helm `GHSA-93vf-7wpc-3qjq`.** Patched Helm (`v4.3.3+` / `v3.22.2+`) blocks external `http(s)://`/`file://` `$ref` resolution in `values.schema.json`. Extending `bjw-s-labs/common` without copy-pasting it into git requires keeping the `$ref` source schema in git, verifying the vendored `Chart.lock` tarball's `$id` matches the `$ref` URL, composing an offline self-contained `values.schema.json` with world-readable `0644` permissions (never `mktemp`'s default `0600`), excluding build scripts from `.helmignore`, and verifying negative tests reject **both** invalid `karinokagi.*` fields AND invalid `common` fields.
- **Clean-checkout test reliability.** Whenever chart dependencies or generated schemas are `.gitignore`d, wire an idempotent `helm-prepare` task as a dependency of `mise run test` and `mise run e2e` so fresh clones pass on the first run without redundant network hits.
- **OCI release & Sigstore supply chain.** Verify `.github/workflows/release.yaml` packages `deploy/helm`, pushes to OCI, captures the immutable `@sha256:...` digest, generates an SPDX SBOM (`syft`), and runs keyless `cosign sign --yes` + `cosign attest --yes --type spdxjson` on that exact digest under least-privilege `permissions` and 40-char SHA-pinned actions.

### 1.2 User-facing documentation & internal governance / ADR accuracy

- **User-facing `README.md`:** Approachable, human-digestible onboarding (not an internal spec dump); opens with accurate project etymology; matches exact `Chart.yaml`, `values.yaml`, `existingSecret` env keys, OCI registry URL, and `cosign verify` / `cosign verify-attestation` flags from `release.yaml`; YAML examples must pass live `helm template`; zero stale Kustomize references; complete upstream attributions and license link.
- **Internal `.agents/docs/` & ADRs:** Verify `go mod tidy` only promotes already-pinned indirect deps with zero `go.sum` drift; zero `PLAN*.md`/`REVIEWER*.md` remain at repo root; `PLAN.md` is byte-identical after relocation; every cited Go symbol, constant, header, env var, manifest path, and relative markdown link in ADRs and reviewer records matches the actual codebase.

---

## Section 2: Audits and Findings So Far

### 2.1 Worker `plan-docs` — `go.mod`, `.agents/docs/**`, `.agents/docs/adr/**`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#82` submission → `#83` **approved** | 0 blocking findings; committed `726914b` (`go.mod`) & `45b9c74` (`.agents/docs/**`, `#84`) |

**Verified (`#83`):** Commit `726914b` promotes only the 3 already-pinned indirect deps (`json-patch/v5`, `go-logr/logr`, `k8s.io/utils`) with zero `go.sum` drift (`mise run verify` and `go mod tidy -diff` clean). Zero `PLAN*.md`/`REVIEWER*.md` remain at repo root; `.agents/docs/PLAN.md` is byte-identical to `HEAD:PLAN.md`; all 5 reviewer records, progress/comments logs, and ADRs `0001`–`0007` + `adr/README.md` fact-checked against actual code symbols, constants, and links.

### 2.2 Worker `user-readme` — `README.md`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#86` submission → `#87` **approved** | 0 blocking findings; committed `1aac0e0` (`#88`) |

**Verified (`#87`):** Opens with **仮の鍵** (*ka-ri no ka-gi* — *"temporary key"*) + crisp one-liner; clear prerequisites, enrollment guide, `existingSecret` table, OCI `cosign verify` + `verify-attestation --type spdxjson` matching `release.yaml` verbatim; both YAML examples pass `helm template`; zero mention of Kustomize; all relative links resolve; complete Attributions and MIT License link.

### 2.3 Worker `helm-chart` — `mise.toml`, `deploy/helm/**`, removal of `deploy/{base,crds}`, test & workflow updates

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#89` submission → `#90` changes requested | 4 concrete defects (1 High, 3 Medium) |
| Round 2 | `#91` fixes → `#92` **approved** | Committed `96bebce` (`#93`, 30 files changed, +2059/-541) |

| # | Severity | Scope | Root cause and exploit/failure mode | Required fix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| H-1 | **High** | `deploy/helm/templates/common.yaml`, `values.karinokagi.schema.json`, `vap_cel_test.go` | YAML numbers unmarshal as `float64`; `printf "%v"` emitted `TELEGRAM_ALLOWED_USER_IDS: "1.23456789e+08,7.654321098e+09"`, crashing KariNoKagi (`[]int64`) at startup. | Preserve string IDs verbatim, format numeric IDs with `printf "%d" (int64 $uid)`, allow `oneOf: [integer, string]` in schema, and add a YAML `-f` regression test. | **Verified fixed and approved** (`96bebce`, `#92`/`#94`). Verified `123456789,7654321098,9007199254740993` renders cleanly. |
| H-2 | **Medium** | `deploy/helm/templates/_helpers.tpl`, `vap_cel_test.go` | `karinokagi.serviceAccountName` ignored `serviceAccount.karinokagi.forceRename`, leaving `ClusterRoleBinding`/`RoleBinding` bound to `karinokagi` while Deployment used `custom-sa` (zero RBAC). | Resolve `controllers.karinokagi.serviceAccount.name`, then `forceRename`, then `nameOverride` (via `tpl`), falling back to `karinokagi.fullname`, with regression test. | **Verified fixed and approved** (`96bebce`, `#92`/`#94`). Verified `ServiceAccount`, `Deployment`, `ClusterRoleBinding`, and `RoleBinding` all synchronize on `custom-sa`. |
| H-3 | **Medium** | `deploy/helm/scripts/build-schema.sh` | `mktemp` created `tmp_out` with mode `0600`, shipping a non-world-readable `values.schema.json` inside the packaged OCI tarball. | `chmod 0644 "${tmp_out}"` before `mv`. | **Verified fixed and approved** (`96bebce`, `#92`/`#94`). Verified `stat -c '%a'` = `644`. |
| H-4 | **Medium** | `mise.toml`, `vap_cel_test.go` | Because `charts/*.tgz` and `values.schema.json` are gitignored, `mise run test` / `mise run e2e` failed on a fresh clone unless `mise run helm-lint` was run manually first; `mainSvc`/`peerSvc` port assertions were missing. | Add fast idempotent `[tasks.helm-prepare]` and wire `depends = ["helm-prepare"]` on `[tasks.test]` and `[tasks.e2e]`; assert `mainSvc` (`8080`, `443`) and `peerSvc` (`ClusterIP: None`, `8444`). | **Verified fixed and approved** (`96bebce`, `#92`/`#94`). Verified simulated clean checkout passes with zero repeat network hits. |

### 2.4 Final Repository-Wide Verification Gate (`#94`, on `HEAD = 96bebce`)

| Gate Command | Status | Verified Result |
| :--- | :--- | :--- |
| `mise run verify` + `mise exec -- go mod tidy -diff` | **PASS** | `all modules verified`, zero diff |
| `mise run helm-lint` | **PASS** | `shellcheck`, `helm dependency build`, `build-schema.sh`, `helm lint --strict` (0 errors/warnings), `helm template` |
| `mise run test` (`go test -race -shuffle=on ./...`) | **PASS** | All 15 Go packages green (`26.76s`) |
| `mise run lint` + `golangci-lint run --build-tags=e2e ./test/e2e/...` | **PASS** | `0 issues` across main + `e2e` build tags |
| `mise run vulncheck` | **PASS** | `No vulnerabilities found.` |
| `mise run test-hooks` | **PASS** | `shellcheck` 0 warnings + 12/12 hook tests PASS |
| `mise run build` | **PASS** | Static `bin/karinokagi` built cleanly; `./bin/karinokagi --help` exit `0`; `git status -s` clean |
| `mise run e2e` (`-tags=e2e -race -shuffle=on`) | **PASS** | All 5 active-active/hook/guardrail/Discord/LLM E2E suites PASS (`51.625s`); `TestKindClusterE2E` skips cleanly under nested-cgroup VM; `git status -s` clean |
