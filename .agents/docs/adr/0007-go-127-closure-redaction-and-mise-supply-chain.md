# ADR 0007: Go 1.27 Closure-Backed Secret Redaction, `mise` Single Toolchain & OCI Helm Supply Chain

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §§1.2, 9, 10, [`REVIEWER-FOUNDATION.md`](../REVIEWER-FOUNDATION.md), [`REVIEWER-FINAL.md`](../REVIEWER-FINAL.md), [`REVIEWER-W4.md`](../REVIEWER-W4.md), [`PLAN-COMMENTS.md`](../PLAN-COMMENTS.md)

## Context

Because KariNoKagi handles Kubernetes ServiceAccount JWTs, LLM API keys, webhook/HMAC secrets, chat bot tokens, callback capability tokens, and private `<verified_user_prompt>` strings—and deploys as a cluster-wide security controller—both runtime logging safety and build/release supply-chain integrity are first-class security boundaries:

1. **Go `fmt` reflection leak on unexported fields:** Defining a secret wrapper as `type Secret string` with `String()`/`GoString()`/`LogValue()` fails when `Secret` is stored in an **unexported** struct field (e.g., `type client struct { apiKey logging.Secret }`): Go's `fmt` package skips `Stringer`/`GoStringer` on unexported fields and prints the underlying `reflect.String` value in plaintext under `%v`/`%+v`/`%#v`.
2. **Toolchain & dependency drift:** Separate tool installers across developer laptops, CI workflows, and release pipelines cause silent version drift (and ambient `CGO_ENABLED=0` breaks `go test -race`).
3. **Deployment ergonomics vs. Kustomize maintenance:** Maintaining raw Kustomize manifests (formerly `deploy/base/` and `deploy/crds/`, removed in commit `96bebce`) duplicates standard Kubernetes Workload/Service/PDB/ServiceAccount boilerplate, lacks typed schema validation for operator configuration, and does not provide signed OCI chart artifacts.

## Decision

1. **Go 1.27 Idioms & Closure-Backed `logging.Secret` (`internal/logging/logging.go`):**
   - Targets `go 1.27.0` (`mise` pinned `1.27.5`), preferring stdlib primitives (`log/slog`, `net/netip`, `http.ServeMux` method/path routing, `slices`, `maps`, `math/rand/v2`, `html/template`, `crypto/subtle`) and keeping direct dependencies strictly limited to the justified families in `go.mod` (`go mod verify` + `go mod tidy -diff` enforced in CI).
   - `logging.Secret` (`type Redacted = Secret`) wraps its raw string inside an **unexported closure** (`type Secret struct { getter func() string }`), constructed via `NewSecret(raw)` and compared in constant time via `ConstantTimeEqual`. Even when embedded in an unexported struct field, `%v`/`%+v`/`%#v` sees only a function pointer—zero secret bytes exist in any reflect-readable field.
   - `NewJSONHandler` / `NewLogger` emit structured JSON exclusively to `os.Stdout` with a defense-in-depth `ReplaceAttr` that calls `a.Value.Resolve()` first, matches sensitive keys (`authorization`, `token`, `jwt`, `cookie`, `setcookie`, `secret`, `password`, `api_key`, `user_prompt`, etc.), and recursively scrubs `http.Header`, `map[string][]string`, `map[string]string`, and `map[string]any` without mutating caller maps.

2. **`mise.toml` as Single DRY Toolchain Source of Truth (`mise.toml`, `.github/workflows/`):**
   - Pins exact versions of every dev, lint, security, Helm, SBOM, signing, and E2E tool in `mise.toml`: `go 1.27.5`, `golangci-lint 2.16.0`, `govulncheck 1.11.0`, `kind 0.33.0`, `kubectl 1.38.0`, `shellcheck 0.12.0`, `syft 1.58.0`, `cosign 3.1.7`, and `helm 4.3.3`.
   - Race-detector tasks (`[tasks.test]`, `[tasks.e2e]`) explicitly set `env = { CGO_ENABLED = "1" }` and depend on fast, idempotent `[tasks.helm-prepare]` (ensuring fresh checkouts build chart dependencies and composed schema automatically with zero repeat network hits); `[tasks.e2e]` sets `-timeout=20m`; `[tasks.build]` sets `CGO_ENABLED = "0"` with `-trimpath -buildvcs=false -ldflags="-s -w"` for bit-for-bit reproducible static binaries; `[tasks.test-hooks]` runs `shellcheck` before `deploy/hooks/test_hooks.sh`; `[tasks.helm-lint]` runs `shellcheck deploy/helm/scripts/build-schema.sh`, `helm dependency build`, schema composition, `helm lint --strict`, and `helm template`.
   - GitHub Actions (`ci.yaml`, `release.yaml`) install all tools through 40-char SHA-pinned `jdx/mise-action`, pin every third-party action to a verified 40-char commit SHA, set top-level `permissions: contents: read` (elevating `id-token: write`, `packages: write`, `attestations: write` only on release/signing jobs), and set `persist-credentials: false` on checkout.

3. **Digest-Pinned Rootless Container & Signed OCI Helm Chart Supply Chain (`Dockerfile`, `deploy/helm/`, `.github/workflows/release.yaml`):**
   - `Dockerfile` pins both multi-arch (`linux/amd64`, `linux/arm64`) OCI index digests (`golang:1.27-bookworm@sha256:d5451473…` → `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872…`), runs `go mod verify`, builds with `CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags="-s -w"`, and runs as `USER 65532:65532` (`readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`).
   - **OCI Helm Chart (`deploy/helm/`, commit `96bebce`):** Replaced Kustomize manifests with `./deploy/helm` built on `bjw-s-labs`'s `common` library chart (`version: 5.5.2`, `oci://ghcr.io/bjw-s-labs/helm`), preserving all 4 admission layers, 2-tier ECDSA P-256 `cert-manager` PKI, least-privilege RBAC (synchronized across `forceRename`/`nameOverride`), HA Deployment/PDB/Services, and CRD (`deploy/helm/crds/`). Because patched Helm `v4.3.3` blocks external `$ref` resolution (`GHSA-93vf-7wpc-3qjq`), `deploy/helm/values.karinokagi.schema.json` declares `allOf: [{"$ref": "...common-5.5.2/.../values.schema.json"}]` in git and `deploy/helm/scripts/build-schema.sh` verifies the `Chart.lock` tarball's `$id` and deterministically composes a `0644` offline `values.schema.json` (`#/$defs/common`) shipped inside the OCI tarball, validating both `common` and `karinokagi.*` fields while credentials reference `existingSecret` rather than plaintext values.
   - `.github/workflows/release.yaml` publishes multi-arch binaries + `SHA256SUMS`, multi-arch OCI container images, and the OCI Helm chart (`oci://ghcr.io/<repo>/charts`), generating SPDX SBOMs (`syft`) and applying keyless Sigstore `cosign sign --yes` + `cosign attest --yes --type spdxjson` bound to immutable `@sha256:...` digests.

## Alternatives Considered

- **`type Secret string` with `String()`/`LogValue()`:** Leaks raw secrets via `fmt` reflection whenever stored in unexported struct fields (caught in `reviewer-foundation` `#14`).
- **Maintaining Kustomize alongside Helm:** Doubles manifest maintenance and risks security drift between two installation methods; consolidating onto one schema-validated, `cosign`-signed OCI Helm chart keeps deployment DRY and verifiable.
- **Copy-pasting `bjw-s-labs` `common` schema into git:** Creates hundreds of lines of unmaintainable schema duplication; `$ref` source extension + deterministic `Chart.lock`-verified composition validates both upstream `common` and `karinokagi` settings offline without duplicating `common` in git.

## Security & Operational Consequences

- **Positive:** Reflection-proof secret redaction; reproducible binaries and digest-pinned rootless containers; end-to-end verifiable Sigstore provenance across binaries, container images, and OCI Helm charts; single DRY toolchain across dev and CI.
- **Trade-offs:** Closure-backed `Secret` incurs one tiny heap allocation per non-empty secret at startup/config load (negligible outside hot loops); Helm OCI distribution requires Helm v3/v4 with OCI support and Kubernetes `>= 1.31`.

## Implementation References

- `internal/logging/logging.go`, `internal/logging/logging_test.go`
- `mise.toml`, `go.mod`, `go.sum`, `internal/tools/deps.go`
- `Dockerfile`, `.github/workflows/ci.yaml`, `.github/workflows/release.yaml`
- `deploy/helm/Chart.yaml`, `deploy/helm/values.yaml`, `deploy/helm/values.karinokagi.schema.json`, `deploy/helm/scripts/build-schema.sh`, `deploy/helm/templates/`, `deploy/helm/crds/`
