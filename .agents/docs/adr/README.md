# KariNoKagi — Architecture Decision Records (ADRs)

This directory captures the core architectural and security decisions behind **KariNoKagi** (`karinokagi.jjgadgets.tech`). Each ADR is grounded in the implementation plan ([`../PLAN.md`](../PLAN.md)), engineering/review logs ([`../PLAN-COMMENTS.md`](../PLAN-COMMENTS.md)), per-reviewer records ([`../REVIEWER-*.md`](../)), and the Go 1.27 / Helm codebase.

| ADR | Title | Status | Primary Packages / Artifacts |
| :--- | :--- | :--- | :--- |
| [0001](./0001-active-active-ha-and-ram-peer-mesh.md) | Active-Active HA Split & `:8444` TLS 1.3 Peer RAM Mesh | Accepted | `internal/attest`, `internal/peer`, `cmd/karinokagi` |
| [0002](./0002-four-layer-admission-and-vap-cel-hardening.md) | 4-Layer Pod Admission, VAP CEL Subresource Guard & Strict JSON Anti-Smuggling | Accepted | `internal/admission`, `deploy/helm/templates/` |
| [0003](./0003-out-of-band-hook-attestation-and-tokenreview-identity.md) | Out-of-Band Harness Hook Attestation & Server-Side `TokenReview` Identity Binding | Accepted | `internal/identity`, `internal/attest`, `deploy/hooks/` |
| [0004](./0004-multi-backend-policy-rendering-and-deterministic-validation.md) | Multi-Backend Policy Rendering & 5-Stage Deterministic Pre-Review Validation | Accepted | `internal/policy`, `internal/validation`, `internal/config` |
| [0005](./0005-dual-review-engines-and-hardened-human-channels.md) | Dual Review Engines (LLM & Human) & Hardened 6-Channel Notification Plane | Accepted | `internal/review/{llm,human,notifier}` |
| [0006](./0006-reconciler-lifecycle-confirmed-deletion-and-domain-migration.md) | Reconciler Lifecycle, Confirmed Deletion Gating & Domain Migration Readiness | Accepted | `internal/controller`, `internal/mcpserver`, `api/v1alpha1` |
| [0007](./0007-go-127-closure-redaction-and-mise-supply-chain.md) | Go 1.27 Closure-Backed Secret Redaction, `mise` Single Toolchain & OCI Helm Supply Chain | Accepted | `internal/logging`, `mise.toml`, `Dockerfile`, `.github/workflows/`, `deploy/helm/` |
