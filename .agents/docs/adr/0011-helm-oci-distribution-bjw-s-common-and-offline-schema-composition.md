# ADR 0011: Helm OCI Distribution, `bjw-s-labs/common` & Offline Schema Composition

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`REVIEWER-W4.md`](../REVIEWER-W4.md), [`PLAN-COMMENTS.md`](../PLAN-COMMENTS.md) §11, [`ADR 0007`](./0007-go-127-closure-redaction-and-mise-supply-chain.md)

## Context

KariNoKagi originally shipped raw Kustomize manifests under `deploy/base/` and `deploy/crds/`. During Wave 4, we consolidated onto a single installation method—an OCI-distributed, keyless `cosign`-signed Helm chart under `deploy/helm/` built on `bjw-s-labs`'s `common` library chart (`5.5.2`). Four concrete engineering and security problems had to be solved cleanly:

1. **Helm `v4.3.3` / `v3.22.2` `GHSA-93vf-7wpc-3qjq` External `$ref` Denial:** Security-patched Helm permanently forbids external `http(s)://` and `file://` `$ref` resolution inside `values.schema.json`. Copy-pasting `bjw-s-labs/common`'s entire schema into git creates hundreds of lines of unmaintainable duplication, while omitting `common`'s schema leaves `controllers.*`, `service.*`, and `persistence.*` unvalidated.
2. **YAML `float64` Scientific Notation Hazard on 64-Bit IDs:** Go's YAML parser unmarshals numbers as `float64`. Rendering integer lists (like `TELEGRAM_ALLOWED_USER_IDS`) with `printf "%v"` emits scientific notation (`1.23456789e+08`) at `>= 1e6`, crashing KariNoKagi's `[]int64` env parser at startup, and YAML floats lose precision above `2^53`.
3. **RBAC `ServiceAccount` Name Synchronization:** `bjw-s-labs/common` supports customizing the `ServiceAccount` name via `controllers.karinokagi.serviceAccount.name`, `serviceAccount.<id>.forceRename`, or `serviceAccount.<id>.nameOverride`. If KariNoKagi's custom `ClusterRoleBinding`/`RoleBinding` template only calls `karinokagi.fullname`, overriding `forceRename` leaves the controller Deployment running with zero RBAC.
4. **Zero Plaintext Secrets & Clean-Checkout Determinism:** Operator tokens (LLM, Discord, Telegram, Matrix, ntfy, Pushover, webhook) must never sit in `values.yaml`, and gitignoring generated `values.schema.json` + `charts/common-5.5.2.tgz` must not break `mise run test` on a fresh clone.

## Decision

1. **Single Installation Method on `bjw-s-labs/common` `5.5.2` (`deploy/helm/`):**
   - Removed Kustomize (`deploy/base/`, `deploy/crds/`) entirely so there is only one DRY deployment surface (`deploy/helm/`).
   - `deploy/helm/Chart.yaml` pins `common` `5.5.2` (`oci://ghcr.io/bjw-s-labs/helm`, locked via `Chart.lock`) and `kubeVersion: ">=1.31.0-0"`.
   - `deploy/helm/templates/common.yaml` deep-copies `.Values`, maps structured `karinokagi.*` settings onto container `env` (preserving user overrides in `controllers.karinokagi.containers.karinokagi.env`), appends `karinokagi.existingSecret` to `envFrom` without duplicating entries, and delegates Workload/Service/PDB/ServiceAccount/Persistence rendering to `bjw-s.common.loader.all`.
   - KariNoKagi-specific security templates (`cert-manager.yaml`, `mutatingwebhook.yaml`, `validatingadmissionpolicy.yaml`, `rbac.yaml`) and the CRD (`deploy/helm/crds/karinokagi.jjgadgets.tech_networkaccessrequests.yaml`) live alongside `common.yaml`, preserving 100% security parity (4 admission layers, 2-tier ECDSA PKI, least-privilege RBAC, rootless `65532:65532`, HA `replicas: 2`, `maxUnavailable: 0`, `PDB minAvailable: 1`).
   - `global.templateEvaluation.excludePaths` in `values.yaml` excludes free-text prompt/preset fields (`LLM_SECURITY_POSTURE`, `DENY_REASON_PRESETS`) so user strings containing `{{ ... }}` are never evaluated as Go templates.

2. **Offline `$ref` Schema Composition (`values.karinokagi.schema.json` + `scripts/build-schema.sh`):**
   - Track `deploy/helm/values.karinokagi.schema.json` in git declaring `allOf: [{"$ref": "https://raw.githubusercontent.com/bjw-s-labs/helm-charts/common-5.5.2/charts/library/common/values.schema.json"}]`.
   - `deploy/helm/scripts/build-schema.sh` extracts `common/values.schema.json` from the `Chart.lock`-verified `charts/common-5.5.2.tgz`, asserts its `$id` equals `.allOf[0]."$ref"` verbatim, rewrites `allOf` to `#/$defs/common`, sets `chmod 0644` (never leaving `mktemp`'s `0600`), and atomically writes `deploy/helm/values.schema.json`.
   - `.gitignore` excludes `deploy/helm/charts/*.tgz` and `deploy/helm/values.schema.json`; `.helmignore` excludes `scripts/` and `values.karinokagi.schema.json`, so packaged OCI charts ship only the composed offline `values.schema.json` (verified in `release.yaml` via `tar -tzf ... | grep -qx "karinokagi/values.schema.json"`).

3. **Safe `int64` List Formatting & Synchronized `ServiceAccount` Helper:**
   - `deploy/helm/templates/common.yaml` formats `karinokagi.notifiers.telegram.allowedUserIDs` by preserving string entries verbatim and rendering numeric entries with `printf "%d" (int64 $uid)`, paired with `oneOf: [integer, string]` in `values.karinokagi.schema.json`.
   - `deploy/helm/templates/_helpers.tpl` (`karinokagi.serviceAccountName`) resolves `controllers.karinokagi.serviceAccount.name` → `serviceAccount.<id>.forceRename` → `serviceAccount.<id>.nameOverride` (via `tpl ... | lower`) → `karinokagi.fullname`, keeping RBAC bindings synchronized with the Deployment SA.

4. **Idempotent `mise` Bootstrap & Keyless Sigstore OCI Release (`mise.toml`, `.github/workflows/release.yaml`):**
   - `[tasks.helm-prepare]` builds `charts/common-*.tgz` and regenerates `values.schema.json` only when missing or older than its inputs, wired via `depends = ["helm-prepare"]` on `[tasks.test]` and `[tasks.e2e]`.
   - `release.yaml` pushes the chart to `oci://ghcr.io/<owner>/<repo>/charts`, extracts the immutable `Digest: sha256:...` from `helm push`, scans the tarball with `syft`, and signs + attests the exact `@sha256:...` digest via keyless `cosign`.

## Alternatives Considered

- **Vendoring `bjw-s-labs/common` schema inline in git:** Bloats git history and risks drift when bumping `common`.
- **Keeping Kustomize alongside Helm:** Doubles maintenance and creates drift between two installation methods.
- **Putting API keys/tokens in `values.yaml`:** Encourages committing plaintext credentials into GitOps repos and leaking them via `helm get values`.

## Security & Operational Consequences

- **Positive:** Single DRY, schema-validated, keyless `cosign`-signed OCI installation path; offline-safe under Helm `v4.3.3+` (`GHSA-93vf-7wpc-3qjq`); zero plaintext secrets in `values.yaml`; fresh checkouts pass `mise run test` cleanly without repeat network downloads.
- **Trade-offs:** Any edit to `values.karinokagi.schema.json` requires running `mise run helm-lint` (or `helm-prepare`) to regenerate the local `values.schema.json` (handled automatically by `mise` task dependencies).

## Implementation References

- `deploy/helm/Chart.yaml`, `deploy/helm/Chart.lock`, `deploy/helm/values.yaml`, `deploy/helm/values.karinokagi.schema.json`, `deploy/helm/.helmignore`, `deploy/helm/.gitignore`
- `deploy/helm/scripts/build-schema.sh`, `deploy/helm/templates/{common.yaml,_helpers.tpl,rbac.yaml,cert-manager.yaml,mutatingwebhook.yaml,validatingadmissionpolicy.yaml}`
- `mise.toml` (`[tasks.helm-prepare]`, `[tasks.helm-lint]`), `.github/workflows/release.yaml` (`helm` job)
- `internal/admission/vap_cel_test.go` (`TestHelmChartRenderingAndSecurityInvariants`)
