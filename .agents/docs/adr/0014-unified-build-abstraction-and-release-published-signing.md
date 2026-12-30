# ADR 0014: Unified `build.yaml` Build Abstraction & GitHub-Release-Driven Signing/Publishing

- **Status:** Accepted
- **Date:** 2026-12-30
- **Related:** [ADR 0007](./0007-go-127-closure-redaction-and-mise-supply-chain.md) (`mise` single toolchain, deterministic builds, cosign supply chain), [ADR 0011](./0011-helm-oci-distribution-bjw-s-common-and-offline-schema-composition.md) (OCI Helm chart as sole install artifact), [ADR 0012](./0012-layered-testing-and-production-faithful-kind-e2e.md) (layered test gates reused by CI/release), [`REVIEWER-FOUNDATION.md`](../REVIEWER-FOUNDATION.md) (CI/release audit), [`PLAN.md`](../PLAN.md)

## Context

The maintainer objective (verbatim): *"add an abstraction build.yaml workflow for all the builds done in GHA (app, image, chart, whatever else gets built). the build process should trigger on every commit and every PR (tagged as either `main` or `pr-<PR number>`), as well as when a GitHub Release is cut. retain the rest of the release process that doesn't belong in the build process in release.yaml. be DRY."*

Before this decision, KariNoKagi's GitHub Actions surface was:

- **`.github/workflows/ci.yaml`** — push-to-`main` + `pull_request` verify/test gate (`contents: read` only): modules, vet, golangci-lint, govulncheck, `helm-lint`, race unit tests, hook suite.
- **`.github/workflows/release.yaml`** — triggered by `push: tags: v*.*.*`; its `verify` job **inlined a second copy** of the CI gate, then three parallel jobs built/published binaries (tar.gz + SHA256SUMS + SPDX SBOMs + `cosign sign-blob` + `gh release create`), the multi-arch OCI image (`packages: write`, `id-token: write`, `attestations: write`), and the OCI Helm chart (same permission set), signing and attesting every artifact inline.
- **`.github/workflows/e2e-kind.yaml`** — production-faithful kind E2E ([ADR 0012](./0012-layered-testing-and-production-faithful-kind-e2e.md), [ADR 0013](./0013-post-quantum-split-pki-mldsa87-baseline.md)); it builds a **local, single-arch, unpublished, unsigned** `karinokagi:e2e` image purely as a test fixture loaded into an ephemeral kind cluster.

Two problems forced the decision:

1. **The release model diverged from observed practice.** The repository's only actual release — `0.0.1` (marked *Latest*, cut 2026-12-30) — was created **externally** as a bare-semver tag plus a GitHub Release. The `push: tags: v*.*.*` trigger never fired for it: the tag does not match the `v*.*.*` glob, and `release.yaml` was the only thing that could create a release (`gh release create` inside the workflow). Automation and practice had silently split.
2. **No build abstraction existed.** Build logic (deterministic multi-arch Go builds, archives, SBOMs, chart packaging) lived only inside `release.yaml`, so it could not run on every commit/PR, and its verify gate was duplicated verbatim in `ci.yaml`. Every new distributable artifact (the maintainer's "whatever else gets built") would have meant yet another copy-pasted pipeline.

Constraints shaping the decision:

- **Job-level `permissions` in GitHub Actions are static** — no expressions are allowed, so a workflow that runs on every commit/PR cannot conditionally withhold scopes; the only lever is *which* scopes a given workflow/job holds at all, plus step-level `if:` gating ([workflow-syntax reference](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)).
- **Fork pull requests** receive read-only `GITHUB_TOKEN` tokens regardless of declared scopes; `persist-credentials: false` is already the repo-wide checkout convention.
- **Cosign keyless signing** (`id-token: write` OIDC) stores signatures and attestations **in the OCI registry** for image/chart digests and as bundle files for `sign-blob` artifacts ([cosign README](https://github.com/sigstore/cosign)); the signing job must therefore be registry-authenticated.
- **`attestations: write`** gates GitHub's *artifact attestations API* (`actions/attest`), **not** Sigstore cosign — the old `release.yaml` held it without ever using it.
- **`mise.toml` is the sole toolchain manager** ([ADR 0007](./0007-go-127-closure-redaction-and-mise-supply-chain.md)); any new CI tooling (actionlint) must enter through `mise`.
- All actions are SHA-pinned; consistency of pins across workflows is an established convention (`REVIEWER-FOUNDATION.md`).

## Decision

We will restructure the GHA CI/build/release surface into **three workflows with orthogonal contracts**, plus one deliberately excluded fixture:

1. **NEW `.github/workflows/build.yaml` — the single build abstraction, dual-mode.** It owns *all* distributable-artifact build logic: deterministic multi-arch (`linux/amd64` + `linux/arm64`) Go binaries, reproducible tar.gz archives, `SHA256SUMS`, SPDX SBOMs; the multi-arch OCI image via `docker/buildx`; and the OCI Helm chart package (with the in-tgz `values.schema.json` composition check from [ADR 0011](./0011-helm-oci-distribution-bjw-s-common-and-offline-schema-composition.md)).
   - **Mode 1 — DIRECT triggers** (`push: branches: [main]`, `pull_request`): side-effect-free build-only runs tagged `main` or `pr-<PR number>`. Artifacts are uploaded only — **no registry writes, no signing**. `BUILD_TAG` is `main` on push and `pr-<N>` on pull request.
   - **Mode 2 — REUSABLE `workflow_call`** with inputs (`tag`, `push_image`, `push_chart`, `chart_version`) and outputs (`build-run-id`, `image-ref`, `image-digest`, `chart-ref`, `chart-digest`, `chart-version`). In release mode it additionally pushes the image and chart to `ghcr.io` and captures digests **fail-closed** (`awk` extraction validated against `^sha256:[0-9a-f]{64}$`). Release tags may be bare semver (`0.0.1`) or `v`-prefixed (`v1.2.3`) — a semver regex plus `${tag#v}` normalization handles both, with fail-closed validation in release mode.
   - **`build.yaml` holds zero `id-token`/`attestations` scopes and zero cosign steps**: the always-running (every commit/PR) workflow is *literally signing-incapable*. Its only elevation is `packages: write` on the image/chart jobs, consumed solely by release-mode push steps gated with `if:`.
2. **REWRITTEN `.github/workflows/release.yaml` — triggered ONLY by `release: types: [published]`** (a GitHub Release has been cut; the `published` event implies the release already exists, so `release.yaml` never creates one). Jobs:
   - **verify** — calls `ci.yaml` via `workflow_call` (the one-line trigger added to `ci.yaml`), reusing the identical gate instead of the old inlined duplicate.
   - **build** — calls `build.yaml` (`workflow_call`) with `push_image=true`, `push_chart=true`, `tag=github.event.release.tag_name`. Because a called workflow's `GITHUB_TOKEN` permissions can only be **downgraded** (never elevated) from the caller, this caller job explicitly declares `permissions: contents: read` + `packages: write` — the explicit caller-side grant is part of the trust model; `build.yaml`'s direct push/PR mode remains inert (step-level `if:` gating, read-only fork-PR tokens).
   - **publish** — the **sole cosign consumer**: downloads the child run's artifacts cross-run via `actions/download-artifact` using the `build-run-id` output (`run-id` + `github-token` + `actions: read`; precedent: [wasmer-sdk](https://github.com/wasmerio/wasmer-sdk/blob/main/.github/workflows/release.yml)), logs in to ghcr, runs `cosign sign-blob` for archives/SBOMs/SHA256SUMS, `cosign sign` + SPDX attest for the image and chart digest refs, and `gh release upload <tag> --clobber` of all assets (idempotent), with a step summary guarded by fail-closed digest checks. `release.yaml` contains **zero build logic**.
3. **`ci.yaml`** gains a one-line `workflow_call:` trigger so its verify/test gate is reused verbatim by `release.yaml`. Triggers and steps are otherwise unchanged.
4. **`e2e-kind.yaml` is deliberately OUTSIDE the build abstraction** (unchanged except the shared action-pin bump). Its local `docker build -t karinokagi:e2e` is a single-arch, unpublished, unsigned **test fixture** for an ephemeral kind cluster — not a distributable artifact — and must not gain registry or release side effects.

**Trust model for static permissions (a core decision, not an afterthought).** Because job permissions cannot be expression-gated, elevation is controlled by *placement*: signing capability exists only in `release.yaml`'s `publish` job, which runs only on `release: published` — an event that already requires release-write access to the repository. The `publish` job holds the union `contents: write` + `packages: write` + `id-token: write` + `actions: read`, justified because (a) the triggering event already implies release-write, (b) cosign sign/attest store signatures/attestations in ghcr, so the signing job must be registry-authenticated, and (c) sign-then-upload ordering is hard (bundles are release assets), so splitting jobs would add artifact round-trips without reducing risk. Step-level `if:` gating inside `build.yaml` keeps the direct mode inert. All checkouts keep `persist-credentials: false`; no `${{ }}` expressions are interpolated into `run:` scripts (values flow through `env:` only); fork-PR tokens are read-only regardless of declared scopes. The same downgrade-only cap binds the caller: `release.yaml`'s `build` job explicitly grants `contents: read` + `packages: write` so the called `build.yaml` release-mode steps can authenticate to ghcr — the caller-side explicit grant is part of this trust model, and direct-mode inertness is unaffected because the registry steps are `if:`-gated.

**Supporting sub-decisions folded into this record** (each a consequence of the architecture above, not separate decisions):
- **`attestations: write` is dropped repo-wide** — it gates GitHub's artifact-attestations API, which cosign does not use; the old `release.yaml` held an unused scope.
- **actionlint as a static workflow-analysis gate**, pinned via `mise` (`"aqua:rhysd/actionlint" = "1.7.12"`) with a new `mise run lint-workflows` task — keeping `mise` the sole toolchain manager per [ADR 0007](./0007-go-127-closure-redaction-and-mise-supply-chain.md).
- **One consistent `jdx/mise-action` pin repo-wide** (v5.7.1 → v5.8.0, SHA `52c224d3fd1306f28093070a2459b5ad26d3fcf7`, verified via `gh api`) across all four workflows; all other action pins unchanged (verified latest). `actions/download-artifact` v8.0.2 (`9000827ccba6bdab643e8b6fd33ac0654aef8333`) is introduced for the cross-run download.
- **Release migration:** the `push: tags: v*.*.*` trigger + in-workflow `gh release create` model is retired. New practice: cut releases with `gh release create` (creates the tag and fires `published`) or the `gh-release` skill; a tag pushed *without* a release no longer publishes anything.

## Alternatives Considered

- **(b) `build.yaml` triggered directly by `release:`:** release-only work (signing, asset upload, release mutation) would leak into the workflow meant to be a pure build abstraction, or would still require a second workflow anyway. Rejected on the orthogonal-contract argument: build.yaml's contract is "produce artifacts"; release.yaml's is "sign, publish, and attach".
- **(c) Status quo — `push: tags: v*.*.*` trigger with `gh release create` inside `release.yaml`:** did not match observed practice (the only real release, bare-semver `0.0.1`, fired nothing), forces release creation into automation, and duplicates build logic per release. Rejected.
- **(d) `workflow_run` coordination (a watcher reacting to build completions):** introduces a polling layer, worse failure semantics (the watcher cannot distinguish failed from still-running builds without extra guards), and weaker security reasoning (the watcher inherits broad triggers). Rejected.
- **(e) A composite action for the build:** cannot span jobs, cannot expose cross-run artifacts, and cannot be triggered independently (push/PR) — the dual-mode requirement rules it out. Rejected.
- **(f) Signing inside `build.yaml` (an early draft):** keeps `id-token`/OIDC signing capability inside the workflow that runs on every commit and PR, violating least privilege given that job permissions are static — a compromised build step in any PR-context run would hold signing scopes. Rejected in favor of placement-based trust (signing only in the release-published caller).

## Security & Operational Consequences

- **Positive:** single source of build logic (DRY) for every current and future distributable artifact; push/PR builds are provably side-effect-free **and** signing-incapable (zero `id-token` in `build.yaml`); the release flow matches observed practice (the GitHub Release is the source of truth, `release: published` is the single trigger); `--clobber` asset uploads are idempotent; one permission scope (`attestations: write`) is dropped repo-wide; actionlint adds a static workflow-analysis gate; action pins are consistent repo-wide.
- **Trade-offs (static-permission trust model):** GitHub Actions job permissions are static, so the design relies on placement + step-level `if:` gating. Mitigations: `workflow_call` is same-repo only; the `release: published` event already requires release-write access; fork-PR tokens are read-only regardless of declared scopes. Residual risk: a malicious change to `build.yaml`'s release-mode push steps would run with `packages: write` — bounded by the same-repo requirement, SHA-pinned actions, and mandatory review.
- **Trade-offs (artifact retention):** release assets depend on the child build run's artifacts, which GitHub retains for 14 days by default; re-running a release publish after retention expiry fails closed (the cross-run download errors) rather than silently publishing incomplete assets. Operators must re-run the full build for old releases.
- **Migration:** a tag pushed **without** a GitHub Release no longer publishes anything (intentional — the old `v*.*.*` tag-push path is retired). Chart/tag version drift (e.g. `Chart.yaml` `0.1.0` vs tag `0.0.1`) is handled by a **warning** gate plus a release-hygiene policy (bump `Chart.yaml` in the release commit), not a hard fail — the chart version is a packaging input, not a security invariant.
- **Neutral:** prereleases fire the full signed path (accepted/desirable for provenance; a `github.event.release.prerelease` gate can be added later if unwanted). The `publish` job holds a permission union (`contents: write` + `packages: write` + `id-token: write` + `actions: read`) — justified above; splitting it would add artifact round-trips without reducing the attack surface, since cosign bundles must be uploaded as release assets after signing.

## Implementation References

- `.github/workflows/build.yaml` (new), `.github/workflows/release.yaml` (rewritten), `.github/workflows/ci.yaml` (one-line `workflow_call:` trigger), `.github/workflows/e2e-kind.yaml` (pin bump only)
- `mise.toml` — `"aqua:rhysd/actionlint" = "1.7.12"`, `[tasks.lint-workflows]`
- [cosign README](https://github.com/sigstore/cosign) — signatures/attestations stored in the OCI registry; `sign-blob` bundles
- [actions/download-artifact](https://github.com/actions/download-artifact) — `run-id`/`github-token` cross-run download
- [GitHub workflow syntax — `permissions`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) — static scopes; fork write-downgrade
- [Events that trigger workflows — `release`](https://docs.github.com/en/actions/using-workflows/events-that-trigger-workflows#release) — `published` semantics
- [docker/metadata-action](https://github.com/docker/metadata-action) — bare-semver tag support; [docker/build-push-action](https://github.com/docker/build-push-action) — digest outputs
- Cross-run artifact precedent: [wasmer-sdk release.yml](https://github.com/wasmerio/wasmer-sdk/blob/main/.github/workflows/release.yml)
- Repo evidence: release `0.0.1` (Latest, bare-semver, cut externally — `git tag` / `gh release list`); `deploy/helm/Chart.yaml` version `0.1.0` (drift example)
