# Reviewer Record — `reviewer-foundation`

| | |
| :--- | :--- |
| **Role** | Independent, adversarial security and Go 1.27 code-quality reviewer (Carbon High), read-only on the repository |
| **Wave** | Wave 1: foundation, toolchain, supply chain, deployment manifests, harness hooks |
| **Workers audited** | `mise-tooling`, `foundation`, `manifests-ci` |
| **Overall status** | **Wave 1 complete.** All 3 workers approved and committed (`7ce4a34`, `65f1029`, `475f85e`) |
| **Related docs** | [`PLAN.md`](./PLAN.md), [`PLAN-PROGRESS.md`](./PLAN-PROGRESS.md), [`PLAN-COMMENTS.md`](./PLAN-COMMENTS.md), [`REVIEWER-SEC.md`](./REVIEWER-SEC.md), [`REVIEWER-CORE.md`](./REVIEWER-CORE.md), [`REVIEWER-W3A.md`](./REVIEWER-W3A.md), [`REVIEWER-FINAL.md`](./REVIEWER-FINAL.md), [`adr/README.md`](./adr/README.md) |

---

## Section 1: Review Charter, Criteria, and What to Look For

This reviewer covers the base that every later package depends on: the toolchain and dependency graph, the logging and configuration layer, the CRD API contract, the Kubernetes deployment and admission manifests, the in-pod harness hook scripts, the container image, and the CI/CD supply chain. A bug here spreads to every later package, so the bar is "secure by default, fail closed at startup, nothing left implicit."

### 1.1 Supply chain and toolchain integrity

- **Verify every artifact you download.** A binary downloaded during setup (toolchain manager, Go, `kind`, `kubectl`) must be checked against the publisher's official checksum file (for example, `SHASUMS256.txt`) *before* it runs. Run the checksum yourself; don't take the author's word for it.
- **Pin to immutable references, and confirm they exist.**
  - Container base images: pin to a registry manifest/index digest (`@sha256:…`). Resolve the digest against the live registry; a placeholder digest is worse than a tag because it looks trustworthy.
  - GitHub Actions: pin to a 40-character commit SHA with a version comment for Renovate. Check each SHA with `git ls-remote`.
- **One source of truth for tool versions.** Local dev, CI, and release should all install tools from one declarative manifest (`mise.toml` + `jdx/mise-action`). If CI installs tools through separate installer actions, versions drift silently.
- **Reproducible builds.** Release binaries need `-trimpath`, `-buildvcs=false`, stripped symbols, and `CGO_ENABLED=0` for static builds. Archives need deterministic metadata (`gzip -n`).
- **Watch for build-environment traps.** For example, an ambient `CGO_ENABLED=0` makes `go test -race` fail outright, so race-test tasks must override it explicitly. Default test timeouts are too short for cluster E2E runs.
- **Module hygiene.** Run `go mod verify` and `go mod tidy -diff` in CI. Every direct dependency must be justified in the plan's ledger. Pre-pin all imports later workers will need (CEL environment, `envtest`) so parallel workers never edit `go.mod`/`go.sum` concurrently.
- **Least-privilege workflows.** Set `permissions: contents: read` at the top level and elevate (`id-token`, `packages`, `attestations`) only on the signing/publishing job. Use `persist-credentials: false` on checkout. Never interpolate `${{ … }}` untrusted context directly into `run:` scripts.
- **Provenance.** Release artifacts should ship with SBOMs (SPDX/CycloneDX via `syft`), `SHA256SUMS`, and keyless Sigstore `cosign` signatures/attestations bound to image digests, not tags.

### 1.2 Secret and sensitive-data handling (logging layer)

- **Assume every value can be formatted.** Check secrets against every path: `%v`, `%+v`, `%#v`, `%s`, `slog.Any`, `json.Marshal`, `encoding.TextMarshaler`, error wrapping, and panic messages.
- **The reflection trap.** Go's `fmt` does not call `String()`/`GoString()` on **unexported struct fields**; it reads the underlying kind through reflection. A secret type whose underlying kind is `string` or `[]byte` leaks in plaintext whenever it sits in an unexported field. Opaque types (for example, a struct wrapping an unexported closure) are the robust fix.
- **Defense in depth at the handler.** Key-based `ReplaceAttr` redaction must resolve `LogValuer`s first and recurse into maps, `http.Header`, and nested `map[string]any`. It must cover synonyms (`authorization`, `token`, `jwt`, `cookie`, `set-cookie`, `api_key`, `secret`, `password`, `user_prompt`).
- **Constant-time comparison** for any secret equality check (`crypto/subtle`).
- **Zero-value safety.** An unset secret must behave predictably (`IsSet() == false`, empty value) and must never panic.

### 1.3 Configuration correctness and fail-closed startup

- **Every enum is validated.** An unknown value is a startup error, not a silent default.
- **Cross-field invariants** (`DEFAULT_GRANT_TTL <= MAX_GRANT_TTL`, token lifetime bounds, error fallback can never be `allow`) are enforced in one `Validate()` path.
- **Validate lazily resolved inputs at startup.** Files referenced by path (security posture files, token paths) should fail the process at boot, not on the first request.
- **Reject partial configuration.** A notifier with a token but no channel/room, or a callback-based provider without a public base URL, fails closed.
- **Default deny lists must actually behave as intended.** Test the *semantics* of defaults, not just their presence. A catch-all entry such as `0.0.0.0/0` in a prefix-overlap blocklist blocks *everything*, including ranges the plan explicitly requires to be allowed (CGNAT). Representation edge cases (IPv4-mapped IPv6 `::ffff:0:0/96`, NAT64 `64:ff9b::/96`) can slip past naive 4-byte vs 16-byte overlap checks.
- **Centralize security predicates.** Put checks like `IsCIDRBlocked` in one DRY helper that every consumer calls, so they can't drift apart.
- **Validate label/annotation domain prefixes** (`IsDNS1123Subdomain`) so domain-migration settings can't produce invalid Kubernetes keys.
- **Logging config objects** (`LogValue()`) never prints secret fields.

### 1.4 API / CRD contract

- **Privacy by omission.** Fields that must never be persisted (for example, `userPrompt`) must not exist in the Go types *or* the CRD schema. Enforce this with a test.
- **RBAC aggregation.** CRDs carrying sensitive cross-tenant metadata must not carry `aggregate-to-view`/`aggregate-to-edit` labels.
- **Go/CRD schema parity.** A recursive test (structs, slices, pointers) checks every JSON tag against the OpenAPI schema so drift is caught.
- **CEL `x-kubernetes-validations`** for cross-field invariants that the schema cannot express (for example, discriminator matching the populated union branch).
- **`DeepCopy` completeness.** Copies must share no slices, maps, or pointers with the original.

### 1.5 Kubernetes manifests and admission

- **Admission policies must cover every write path.** A `ValidatingAdmissionPolicy` matching only `pods` misses `pods/status` and `pods/ephemeralcontainers`. Those subresources reset `spec` but **not** `metadata.labels`, so labels stay mutable through them.
- **CEL null-safety.** Every `object.metadata.labels` / `oldObject.metadata.labels` access is guarded with `has()`. A runtime CEL error under `failurePolicy: Fail` denies every pod in the cluster, so correctness and availability are both at stake.
- **Webhook scoping.** Use `namespaceSelector`/`objectSelector` so system and controller pods never call the webhook (no bootstrap deadlock), plus `failurePolicy: Fail`, `sideEffects: None`, and an explicit `reinvocationPolicy`.
- **PKI for HA rotation.** A self-signed leaf with `rotationPolicy: Always` has no stable trust anchor. Replicas mid-rotation reject each other, and the webhook `caBundle` goes stale. Use a 2-tier CA (bootstrap self-signed issuer → CA certificate → CA issuer → leaf). Key usages must match the key algorithm: `keyEncipherment` is RSA-only (RFC 5480).
- **Workload hardening.** Use restricted Pod Security Standards, `runAsNonRoot`, a fixed non-root UID/GID, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, a RAM-backed `/tmp`, and minimal secret file modes.
- **HA posture.** Use `replicas >= 2`, `maxUnavailable: 0`, pod anti-affinity/topology spread, a PDB, a headless peer service with `publishNotReadyAddresses: false`, and TLS SANs that cover the per-pod peer DNS names.
- **RBAC least privilege.** No wildcards, no cluster-wide `secrets` reads, and namespace-scoped `Role`s for leases, endpoint slices, and events.

### 1.6 In-pod harness hook scripts (shell / TS / Python)

- **Strict shell mode.** Use `set -euo pipefail`, `inherit_errexit`, and `umask 077`, and require `shellcheck` to be clean.
- **Untrusted identifiers.** Sanitize session IDs with an allowlist, rejecting `/`, `\`, `..`, leading dots, and shell metacharacters. Check for symlinks, ownership, and directory-instead-of-file at staging paths, and use `mv -T` so a pre-created directory can't capture the file.
- **No injection.** Build JSON with `jq --arg/--rawfile`, never by string interpolation.
- **No token exposure.** Bearer tokens never appear on argv (`/proc/<pid>/cmdline`). Pass them via fd/`--config` or a file.
- **Least data egress.** The user prompt is read and sent *only* for the single tool that needs it.
- **Reserved field smuggling.** Hooks must reject model-supplied reserved fields (for example, `_attestation_id`) before any network call. In hash-matching harnesses the model's input reaches the server verbatim.
- **Lifecycle hooks fail closed.** If a session-end/turn-end event carries an unrecognized or missing session ID, the hook must error. It must not return silently, because that leaves prompts on disk and grants active. Check that event-type filtering happens *before* the ID check, and that every payload shape the harness can send is handled.
- **Runtime-tested.** Every hook path is exercised end-to-end against a mock server, including non-shell plugins (Node/TS, Python).

### 1.7 Go 1.27 code quality and testing standards

- Use modern stdlib (`log/slog`, `net/netip`, `slices`, `maps`, method/path `ServeMux`). Keep code DRY and idempotent.
- Write tests first. Tests must be deterministic and run under `-race -shuffle=on`, with no network access and no live cluster.
- Run `go vet`, `golangci-lint`, and `govulncheck` clean.
- **Commit hygiene in a shared working tree.** Use path-scoped commits only (`git add -- <owned paths>`), never `git add -A`/`.`/`commit -a`, one commit per approved worker, and no pushes unless asked.

---

## Section 2: Audits and Findings So Far

### 2.1 Worker `mise-tooling` — `mise.toml`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#5` submission → `#7` changes requested | 3 findings |
| Round 2 | `#8` fixes → `#9` **approved** | Committed `7ce4a34` (`#10`) |

**Verified on submission:** The `mise v2026.12.19` binary SHA-256 (`0ac81ba5…`) matches the official `SHASUMS256.txt` entry, and the extracted tarball hash is `7fee46c8…`. `jdx/mise-action@a5ec3d50…` (`v5.7.1`) was confirmed with `git ls-remote`. All tools resolve under `~/.local/share/mise/installs`.

| # | Severity | Scope | Root cause and failure mode | Required fix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| F-1 | Medium | `mise.toml` `[tools]`, `[tasks.test-hooks]` | It wasn't really the single source of truth: `shellcheck`, `syft`, and `cosign` were missing, so CI/release would drift onto separate installer actions. The security-critical bash hooks had no static analysis. | Pin `shellcheck 0.12.0`, `syft 1.58.0`, `cosign 3.1.7`, and run `shellcheck` before `test_hooks.sh`. | **Verified fixed and approved** (`7ce4a34`) |
| F-2 | Medium | `[tasks.test]`, `[tasks.e2e]` | `go test -race` fails outright under an ambient `CGO_ENABLED=0` (common in CI and containers). E2E would flake on the 10-minute default timeout. | `env = { CGO_ENABLED = "1" }` on the race tasks; `-timeout=20m` on e2e. | **Verified fixed and approved** (`7ce4a34`) |
| F-3 | Low | `[tasks.build]` | Without `-buildvcs=false`, VCS metadata made binaries depend on the worktree, which broke reproducibility (`PLAN.md` §10.3). | Add `-buildvcs=false`. | **Verified fixed and approved** (`7ce4a34`) |

### 2.2 Worker `manifests-ci` — `deploy/base/**`, `deploy/hooks/**`, `Dockerfile`, `.github/workflows/**`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#11` submission → `#13` changes requested | 5 findings (4 High, 1 Minor) |
| Round 2 | `#15` fixes → `#17` **approved** | Committed `65f1029` (`#18`) |

**Verified on submission:** Both multi-arch OCI index digests (`golang:1.27-bookworm@sha256:d5451473…`, `distroless/static-debian12:nonroot@sha256:afa5c872…`) were checked against the live Docker Hub and GCR registries. All 8 action SHAs were confirmed with `git ls-remote`. Also checked: top-level `contents: read`, no `${{ }}` script injection, restricted PSS namespace, least-privilege RBAC (no `secrets`, no wildcards, no aggregation), PDB, services, webhook selectors, `shellcheck` clean, fd-3 token passing.

| # | Severity | Scope | Root cause and failure mode | Required fix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| F-1 | **High** | `deploy/base/cert-manager.yaml` | The leaf was issued directly by a `selfSigned` issuer with `rotationPolicy: Always`, so `ca.crt == tls.crt` and there was no stable CA. During the 60–90s kubelet Secret propagation skew across replicas, peers reject each other on `:8444` (`unknown authority`) and the `failurePolicy: Fail` webhook blocks pod admission. ECDSA keys were also paired with `key encipherment`, which RFC 5480 reserves for RSA. | Use a 2-tier ECDSA P-256 PKI: bootstrap self-signed `Issuer` → `isCA` root `Certificate` (`digital signature, cert sign, crl sign`) → CA `Issuer` → leaf (`server auth, digital signature`). | **Verified fixed and approved** (`65f1029`) |
| F-2 | **High** | `deploy/base/validatingadmissionpolicy.yaml` | The VAP matched only `pods`. `pods/status` and `pods/ephemeralcontainers` updates reset `spec` but not `metadata.labels`, so a principal holding those subresource rights could rewrite `enrolled`/`pod-id` on a running pod. | Add a `resourceRules` entry for `UPDATE` on `pods/status` and `pods/ephemeralcontainers`. | **Verified fixed and approved** (`65f1029`) |
| F-3 | **High** | `deploy/hooks/karinokagi-hook.sh` | The hook accepted model-supplied `_attestation_id` in `tool_input`. In DeepSeek hash-matching mode the model's input reaches `/mcp` verbatim, so an injected ID sends lookup down the ID path with an attacker-chosen value. Separately, a directory pre-created at the prompt path would capture `mv`'s temp file. | Fail closed (exit 2, no HTTP) if `tool_input` already has `_attestation_id`, and add a test. Guard against directories at the path and use `mv -f -T`. | **Verified fixed and approved** (`65f1029`) |
| F-4 | **High** | `deploy/hooks/opencode-plugin.ts`, `test_hooks.sh` | `if (!sessionId) return;` ran before the `event.type` filter, and the `properties.info.id` shape (`session.deleted`) was not handled. Lifecycle events therefore failed open *silently*: the prompt stayed on disk and turn/session grants stayed active. The TS plugin had no runtime test. | Return early on unrelated events first, resolve `sessionID ?? session_id ?? info?.id ?? id`, always invoke the hook (so a missing ID throws), and run the plugin live under Node `--experimental-strip-types` in the test suite. | **Verified fixed and approved** (`65f1029`; 12/12 hook suites pass) |
| F-5 | Minor | `.github/workflows/ci.yaml`, `Dockerfile` | CI did not detect drift between `go.mod` and `go.sum`. Container `EXPOSE` did not match the deployment ports. | Add `go mod tidy -diff` after `go mod verify`, and `EXPOSE 8080 8081 8082 8443 8444`. | **Verified fixed and approved** (`65f1029`) |

### 2.3 Worker `foundation` — `PLAN.md`, `go.mod`/`go.sum`, `internal/tools`, `internal/logging`, `internal/config`, `api/v1alpha1`, `deploy/crds`

| Round | Board refs | Outcome |
| :--- | :--- | :--- |
| Round 1 | `#12` submission → `#14` changes requested | 4 findings (1 Critical, 2 High, 1 Medium) |
| Round 2 | `#16` fixes → `#19` **approved** | Committed `475f85e` (`#20`) |

**Verified on submission:** `PLAN.md` is byte-identical to the uploaded original. The unmanaged Go install was removed, leaving `mise` as the only toolchain. `verify`, `tidy -diff`, `lint`, `vulncheck`, and `-race` tests are green on Go 1.27.5. There are no `userPrompt` fields and no aggregation labels, the status subresource and 7 printer columns are present, and `DeepCopy` shares no memory with the original.

| # | Severity | Scope | Root cause and failure mode | Required fix | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| F-1 | **Critical** | `internal/config/config.go` (`DefaultBlockedCIDRs`), `config_test.go` | (a) Literal `0.0.0.0/0` and `::/0` in the overlap blocklist rejected *every* address, including CGNAT `100.64.0.0/10` (explicitly required) and public IPs. The test hid this with a `continue` workaround. (b) `::ffff:169.254.169.254/128` and `64:ff9b::a9fe:a9fe/128` do not `Overlaps()` the 4-byte IPv4 ranges in `net/netip`, which bypassed the metadata and RFC1918 blocks. | Remove `0.0.0.0/0` and `::/0` (default routes are still caught by the minimum prefix lengths and by RFC1918/loopback overlap). Add `::ffff:0:0/96` and `64:ff9b::/96`. Centralize `(*Config).IsCIDRBlocked` with an `Is4In6()` unmap re-check. Delete the workaround and test the allowed/blocked matrix directly. | **Verified fixed and approved** (`475f85e`) |
| F-2 | **High** | `internal/logging/logging.go` | `type Secret string` leaked in plaintext under `%v/%+v/%#v` whenever it sat in an *unexported* struct field, because `fmt` reads it through reflection. `slog.Any` maps and `http.Header` bypassed key redaction. | Make `Secret` an opaque closure-backed struct (`NewSecret`, `ConstantTimeEqual`). Call `Resolve()` before redaction, add `jwt` and `cookie`, and recursively scrub maps and headers. | **Verified fixed and approved** (`475f85e`) |
| F-3 | **High** | `internal/config/config.go` | `PeerTokenPath` was missing for `:8444` peer auth. Domain prefixes were not validated. A missing posture file failed on the first request instead of at startup. `ntfy`/`pushover` were allowed without a `PUBLIC_BASE_URL`. | Add `PEER_TOKEN_PATH`, `IsDNS1123Subdomain` on the domain and legacy prefixes, eager `ResolveLLMSecurityPosture()`, and require `PUBLIC_BASE_URL` for callback-based providers. | **Verified fixed and approved** (`475f85e`) |
| F-4 | Medium | `internal/tools/deps.go`, CRD YAML, `networkaccessrequest_test.go` | Wave 2 CEL tests would have needed `go.mod` edits. The CRD had no `destinationType` ↔ branch consistency rule. The parity test did not recurse into nested types. | Pin `k8s.io/apiserver/pkg/cel/environment` and `controller-runtime/pkg/envtest`, add a CRD `x-kubernetes-validations` rule on `spec`, and make the schema parity test recursive. | **Verified fixed and approved** (`475f85e`) |

### 2.4 Outstanding items for this reviewer

None for Wave 1. Wave 3 deliverables that touch this domain (`cmd/karinokagi/main.go` wiring, any new manifest/RBAC changes for the reconciler and MCP server, E2E workflow additions) should be routed back through these criteria.

---

## Re-audit: Unified Build Abstraction (2026-12-30, ADR 0014)

The §1.1 supply-chain criteria were re-applied to the restructured GHA surface (new `.github/workflows/build.yaml`, rewritten `release.yaml`, additive `ci.yaml` + `e2e-kind.yaml` pin bumps, `mise.toml`). All checks below were actually run in this worktree; results recorded verbatim.

- **SHA pins verified via `git ls-remote` (2026-12-30):**
  - `jdx/mise-action` v5.8.0 → `52c224d3fd1306f28093070a2459b5ad26d3fcf7` ✓ (matches the approved pin; one consistent pin across all 6 `jdx/mise-action` references repo-wide)
  - `actions/download-artifact` v8.0.2 → `9000827ccba6bdab643e8b6fd33ac0654aef8333` ✓
  - Spot-checks of pre-existing pins all still match their tags: checkout v7.0.1 `3d3c42e5aac5ba805825da76410c181273ba90b1` ✓, upload-artifact v7.0.2 `cf430e030ddbb5b0abf93d22962f4752f3646cd9` ✓, setup-qemu-action v4.4.0 `99012661954931238ded8c8b007157a8430204e1` ✓, setup-buildx-action v4.4.1 `f87e5991a6d7451dcb8d9637bfbc97413f497069` ✓, login-action v4.8.0 `8aa5831fb8d48d8f76594c7ddde61ae58019f550` ✓, metadata-action v6.2.0 `dc802804100637a589fabce1cb79ff13a1411302` ✓, build-push-action v7.4.0 `c3c9e263c25d99ce0380d002d59b67737d91b0dc` ✓.
- **Least privilege:** `build.yaml` (the every-commit/every-PR workflow) is literally signing-incapable — `grep -c cosign build.yaml` = 0, zero `id-token`, zero `attestations` scopes; its only elevation is `packages: write` on the image/chart jobs, consumed solely by release-mode steps gated with `if:`. The `release.yaml` `publish` job holds the union `contents: write` + `packages: write` + `id-token: write` + `actions: read`, justified per the ADR 0014 trust model: (a) `release: published` already requires release-write access, (b) cosign sign/attest store signatures/attestations in ghcr, so the signing job must be registry-authenticated, (c) splitting sign-then-upload across jobs would add artifact round-trips without reducing risk. `attestations: write` is dropped repo-wide (it gated GitHub's artifact-attestations API, which cosign never uses — the old `release.yaml` held it unused). The `verify` gate is now reused verbatim via `workflow_call` instead of inlined.
- **Fail-closed capture:** OCI chart digests validated against `^sha256:[0-9a-f]{64}$` before being exported; release-mode tags must match semver (`^v?[0-9]+\.[0-9]+\.[0-9]+…`, tolerating bare `0.0.1` and `v1.2.3`); `${PR_NUMBER:?…}` / `${GITHUB_REF_NAME:?…}` / `${INPUT_TAG:?…}` guards; the run-summary step re-checks both digests are non-empty before summarizing.
- **`persist-credentials: false`:** present on all 6 checkout steps across the 4 workflows (grep counts: build 3/3, ci 1/1, e2e 1/1, release 1/1).
- **Env-only interpolation:** a scripted scan confirms no `${{ }}` expression appears inside any `run:` block of any of the 4 workflows; all dynamic values flow through `env:`. Deliberate hardening: `GITHUB_EVENT_PULL_REQUEST_NUMBER` is **not** a documented GitHub default env var (checked against the workflow-commands docs), so the PR number is passed explicitly as `PR_NUMBER: ${{ github.event.pull_request.number }}` and consumed as `${PR_NUMBER:?missing PR number}`.
- **actionlint:** new gate `mise run lint-workflows` (`aqua:rhysd/actionlint` 1.7.12, pinned via `mise.toml`, keeping `mise` the sole toolchain manager per ADR 0007) → **exit 0, zero findings**. Two shellcheck findings surfaced by actionlint in the first draft were fixed in place rather than suppressed (no `# actionlint-ignore` anywhere): SC2129 (individual `>>` redirects in the chart-params step → grouped `{ … } >> "${GITHUB_OUTPUT}"`) and SC2337 (`tar -tzf … | grep -qx …` under pipefail → here-string `grep -qx … <<< "$(tar -tzf …)"`, eliminating the grep-early-exit/SIGPIPE race).
- **Reproducible builds & single toolchain source (unchanged from Wave 1):** binaries keep `-trimpath -buildvcs=false -ldflags="-s -w"` with `CGO_ENABLED=0`; archives keep deterministic `tar --sort=name --mtime --owner=0 --group=0 --numeric-owner | gzip -n`; every workflow installs tools from `mise.toml` via the one `jdx/mise-action` pin; `go mod verify` + `tidy -diff` remain in the CI gate.

**Outcome (round 1):** no new findings. The restructured surface satisfied §1.1 in full, with one exception found by the reviewer in round 2 and fixed below.

### Addendum (2026-12-30, review round 2) — B1 caller-permission fix, NB1 README corrections, NB3 cache research

- **B1 (blocking, fixed): reusable-workflow caller-permission downgrade cap.** A called workflow's `GITHUB_TOKEN` permissions can only be **downgraded** from the caller, never elevated. `release.yaml`'s `build` caller job originally declared `permissions: contents: read`, which silently capped `build.yaml`'s declared `packages: write` in the image/chart jobs → release-mode ghcr login/push would fail 401/403. Fix applied: the caller job now explicitly declares `contents: read` + `packages: write` with an in-file comment citing the cap + ADR 0014 trust model. `verify`/`publish` jobs untouched.
- **Re-verified after the fix (real results):** `id-token` scope appears ONLY in `release.yaml`'s publish job; `attestations:` scopes = 0 repo-wide; `grep -c cosign build.yaml` = 0; `persist-credentials: false` on all 6/6 checkout steps; scripted scan: zero `${{ }}` inside any `run:` block; `mise run lint-workflows` (actionlint 1.7.12) re-run → **exit 0, zero findings** (no suppressions added).
- **NB1 (fixed): `README.md` stale release/signing docs.** The "Every release tag (`v*.*.*`) signs..." sentence described the retired tag-push model — reworded to the GitHub-Release-driven model (`gh release create` / UI / `gh-release` skill; bare or `v`-prefixed semver; `published` event triggers signing). The cosign `IDENTITY_REGEXP` trailing `v` was dropped (`...release.yaml@refs/tags/`), so verification works for bare-semver releases like the repo's actual `0.0.1` as well as `v`-prefixed ones; identities remain `release.yaml`-based because all signing happens in its publish job. No other README line referenced the tag-push trigger.
- **NB3 (researched, workflow deliberately UNCHANGED): fork-PR `cache-to: type=gha` behavior.** Evidence chain: (1) *If* a gha cache export is denied it **is fatal** — docker/build-push-action#1571 shows `error writing layer blob: failed to reserve cache` failing the build step under read-only cache access, and Docker's official docs (docs.docker.com/build/ci/github-actions/cache, "Cache write restrictions") confirm this failure mode and recommend omitting `cache-to` for read-only workflows. (2) *But* the denial premise does not hold for this workflow's triggers under GitHub's current policy. The June 2026 read-only-cache restriction for untrusted triggers (originally announced at github.blog on 2026-06-26 — that changelog URL was unretrievable at audit time; the same policy is documented in the official, retrievable source [`github/docs` `content/actions/reference/workflows-and-actions/dependency-caching.md`](https://github.com/github/docs/blob/main/content/actions/reference/workflows-and-actions/dependency-caching.md)) issues read-only cache access only when the event is untrusted AND the execution context/cache scope resolves to the **default-branch SHA**; triggers using a non-default-branch scope keep read-write. The docs state verbatim: "The `pull_request` event is not affected. Caches created by a `pull_request` run are already scoped to the merge ref (`refs/pull/.../merge`) and cannot be written to the default branch's scope." `build.yaml` triggers are `push: [main]` (trusted) and `pull_request` with default types (merge-ref scope) — including fork PRs, whose cache writes go to the merge-ref scope, not the default branch. build-push-action#688 (maintainer) confirms `type=gha` is supported on PR runs. **Decision:** no workflow change; the ungated `cache-to: type=gha,mode=max` is correct for every trigger `build.yaml` can receive. **Accepted limitation:** if GitHub ever extends read-only cache tokens to fork-PR merge-ref runs, PR builds would fail at cache export (fatal per #1571) — revisit then, ideally by gating `cache-to` off for fork PRs (`github.event.pull_request.head.repo.fork`). No empty-string or expression hacks were applied because none is needed today.

---

## Re-audit: Continuous Dev-Artifact Push Under Build Tags (2027-01-01, ADR 0015)

The §1.1 supply-chain criteria were re-applied to the ADR 0015 amendment (direct push/PR builds now push **unsigned** dev artifacts to ghcr under bounded build tags; the `push_image`/`push_chart` `workflow_call` inputs are retired; a shell-computed fail-closed fork gate replaces them). All checks below were actually run in this worktree; results recorded verbatim.

- **Contract greps (real results, 2027-01-01):** `grep -cE 'cosign (sign|attest|verify)' .github/workflows/build.yaml` = **0** (case-sensitive; the chart login step NAME contains "Cosign" but there is no cosign invocation); `grep -c 'id-token:' build.yaml` = **0**; `grep -c 'attestations:' build.yaml` = **0** — `build.yaml` remains literally signing-incapable, so dev-tag artifacts are unsigned by construction and releases remain the only signed/verified path (ADR 0015 Decision §5). `persist-credentials: false` on **6/6** checkout steps (build 3/3, ci 1/1, e2e 1/1, release 1/1). Scripted scan: **zero** `${{ }}` inside any `run:` block of any of the 4 workflows — all dynamic values flow through `env:`. `grep -rn 'push_image\|push_chart' .github/` = **zero hits**; the tokens survive only under `.agents/docs/` (ADR 0014 history, ADR 0015 decision/alternatives, dev-guide flow note).
- **Fork gate fail-closed reasoning (incl. the deleted-fork null case):** pushes are allowed iff `release_mode == true` OR the event is not `pull_request` OR `HEAD_REPO_FULL_NAME` is non-empty AND equals `github.repository`. The gate uses the **positive** same-repo comparison instead of the negated `!…head.repo.fork` idiom: a PR whose head repository was deleted has `head.repo.full_name == ""`, which never equals `github.repository`, so the run is **denied** (fail-closed) instead of failing open — the negated-fork-check fail-open hazard is documented in ADR 0015 Context §3 / Alternatives (d). Fork tokens are read-only per GitHub docs regardless; the gate prevents doomed logins/red checks rather than changing what is achievable. Release mode always pushes (the sole caller is `release.yaml`, same-repo only — `workflow_call` cannot be invoked cross-repo).
- **Action pins:** **no new actions** — the 9 distinct SHA pins are byte-identical to `HEAD` (sorted pin-list `diff` of `HEAD` vs worktree: 0 differing lines; 9/9 both sides). No `# actionlint-ignore` / suppressions added anywhere.
- **Caller-grant reasoning intact:** `release.yaml`'s `build` caller job still explicitly declares `contents: read` + `packages: write` under the downgrade-only-cap rationale (a called workflow's token scopes can only be **downgraded** from the caller — ADR 0014 trust model, B1 above); only the stale "direct mode stays inert" sentence was reworded to the ADR 0015 posture (direct runs push only for same-repo contexts; fork PRs gated off; their tokens are read-only per GitHub docs). The `verify`/`publish` jobs are byte-identical (verified: the `publish` job text is identical to `HEAD`, and `git diff` shows only the caller comment + the two removed input lines).
- **`github.ref` inheritance verification (decisive for the `type=semver` tags block):** **CONFIRMED** from authoritative sources — the official [`events-that-trigger-workflows` `workflow_call` section](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_call) (github/docs `content/actions/reference/workflows-and-actions/events-that-trigger-workflows.md`) states the called workflow's webhook event payload is "Same as the caller workflow" and `GITHUB_SHA`/`GITHUB_REF` are "Same as the caller workflow". `release.yaml` runs at `refs/tags/<release tag>`, so the `build.yaml` child inherits `refs/tags/<tag>` and metadata-action's `type=semver`/`type=sha` entries fire correctly in release mode; cross-referenced with fullsend-ai/fullsend#3745 (github context inheritance through `workflow_call` chains). No hardening fallback (shell-computed raw tags) was needed; the verification is recorded in the YAML comment above the `tags:` block.
- **actionlint:** `mise run lint-workflows` (isolated `MISE_*` dirs; 10/10 tools installed from `mise.toml`) → **exit 0, zero findings** after one in-place fix: the new image job name contains `": "` and had to be YAML-quoted (`name: "Build Multi-Arch OCI Image (Push: build tag or release semver)"`) — the first run failed (exit 1, `[syntax-check] mapping values are not allowed in this context`), was fixed, and the re-run was clean. No suppressions.

**Outcome:** no new findings. The ADR 0015 amendment preserved every §1.1 invariant that ADR 0014 established (signing-incapable `build.yaml`, env-only interpolation, SHA pins, `persist-credentials: false`, fail-closed capture), and the new push surface is bounded by the same mitigations (same-repo requirement, mandatory review, actionlint gate).

---

## Re-audit: Dev-Chart Base from Latest GitHub Release Tag (2027-01-02, ADR 0016)

The §1.1 supply-chain criteria were re-applied to the ADR 0016 amendment (the direct-mode chart floating-prerelease base is resolved at build time from the **latest GitHub release tag** via `gh api repos/${REPOSITORY}/releases/latest`, replacing ADR 0015's `Chart.yaml`-derived base; one `GH_TOKEN: ${{ github.token }}` env addition to the chart-params step; release mode, triggers, gates, and every signing contract untouched). All checks below were actually run in this worktree; results recorded verbatim.

- **actionlint (real result, 2027-01-02):** `mise run lint-workflows` with isolated `MISE_*` dirs (`/tmp/mise-impl3/{data,cache,state,config}` + `GOPATH`/`GOCACHE`; `mise trust` + `mise install` → 10/10 tools from `mise.toml`) → **exit 0, zero findings** across all 4 workflows. No `# actionlint-ignore` / suppressions added anywhere.
- **Contract greps (real results, 2027-01-02):** `grep -cE 'cosign (sign|attest|verify)' .github/workflows/build.yaml` = **0**; `grep -c 'id-token:' build.yaml` = **0**; `grep -c 'attestations:' build.yaml` = **0** — `build.yaml` remains literally signing-incapable (ADR 0014/0015 invariant). `persist-credentials: false` on **6/6** checkout steps (build 3/3, ci 1/1, e2e 1/1, release 1/1). Scripted indent-aware scan of all 4 workflows: **zero** `${{ }}` inside any `run:` block — the new base resolution consumes only `env:` values (`REPOSITORY`, `BUILD_TAG`) and the step-scoped `GH_TOKEN`. Sorted pin-list `diff` vs `HEAD`: **empty** (26/26 `uses:` SHA pins identical on both sides — no new or changed actions). `git diff HEAD -- .github/workflows/release.yaml`: **empty** — the release path is byte-identical.
- **`gh api` endpoint semantics verified live (2027-01-02):** unauthenticated `https://api.github.com/repos/ciel-shieru/KariNoKagi/releases/latest` → `tag_name: 0.0.1`, `draft: false`, `prerelease: false` (published `2026-12-30T02:13:03Z`); the full releases list contains exactly that one release. Confirms the documented semantics (most recent **non-prerelease, non-draft** release by `created_at`) and that the repo's latest release is `0.0.1` → the dev base resolves to `0.0.1-main` / `0.0.1-pr-<N>` today. A 404 (no releases) and non-semver tags hit the fail-closed `Chart.yaml` fallback with a visible `::warning::` — the build never fails for the degenerate case.
- **Chart-job permissions check (no elevation):** the chart job's `permissions` block is still exactly `contents: read` + `packages: write` (+ the pre-existing "no id-token, no attestations" NOTE) — byte-identical to `HEAD`; `git diff` contains zero permission-scope lines. `contents: read` suffices for `gh api …/releases/latest` (a read-only REST call), so `GH_TOKEN: ${{ github.token }}` adds no capability — `build.yaml` remains signing-incapable and the workflow-level `permissions: contents: read` default is unchanged.
- **Shell simulations (8/8 pass; stubbed `gh` + fake `Chart.yaml` version `0.1.0`; the chart-params `run:` block extracted verbatim from the edited workflow into `/tmp`, `set -euo pipefail`):** (a) `gh` → `0.0.1` → `chart_version=0.0.1-main`, exit 0; (b) `gh` → `v1.2.3` → `1.2.3-main` (leading `v` stripped), exit 0; (c) `gh` → `1.2.3+abc` → `1.2.3-main` (`+buildmetadata` stripped), exit 0; (d) `gh` exits non-zero (404 case) → fallback `0.1.0-main` + `::warning::…(got '<none>')…` emitted, exit 0; (e) `gh` → non-semver `beta-week` → fallback + warning (got 'beta-week'), exit 0; (f) `gh` → empty string → fallback + warning (got '<none>'), exit 0; (g) `RELEASE_MODE=true`, `INPUT_TAG=v1.2.3` → `chart_version=1.2.3` (= `${INPUT_TAG#v}`), **gh invoked 0 times** — release path untouched; (h) `INPUT_CHART_VERSION=9.9.9` → `9.9.9` wins over everything, **gh invoked 0 times**. All 8 cases exited 0; `GITHUB_OUTPUT` carried the correct `repo`/`ref`/`version` triple in every case.

**Outcome:** no new findings. The ADR 0016 amendment changed exactly one workflow logic surface (the direct-mode chart-version base derivation) plus one env line, preserved every §1.1 invariant re-verified above (signing-incapable `build.yaml`, env-only interpolation, SHA pins, `persist-credentials: false`, fail-closed capture, least privilege — no permission elevation), and the release path is provably byte-identical.

