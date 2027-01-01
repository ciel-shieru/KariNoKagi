# KariNoKagi — Architecture Decision Records (ADRs)

This directory captures the core architectural and security decisions behind **KariNoKagi** (`karinokagi.jjgadgets.tech`). Each ADR answers the **"why"** behind a design choice and is grounded in [`AGENTS.md`](../../../AGENTS.md), the deep agent guides ([`ARCHITECTURE-AND-FLOWS.md`](../ARCHITECTURE-AND-FLOWS.md), [`SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md`](../SECURITY-MODEL-AND-DEFENSE-IN-DEPTH.md), [`DEVELOPMENT-AND-TESTING-GUIDE.md`](../DEVELOPMENT-AND-TESTING-GUIDE.md)), the implementation plan ([`PLAN.md`](../PLAN.md)), engineering/review logs ([`PLAN-COMMENTS.md`](../PLAN-COMMENTS.md)), per-reviewer records ([`REVIEWER-*.md`](../)), and the Go 1.27 / Helm codebase.

> **Maintenance Rule:** Per [`AGENTS.md`](../../../AGENTS.md), every agent making an architectural or security design decision MUST document it in a new numbered ADR here (`0013-*.md`, …) and add it to the index below.

| ADR | Title | Status | Primary Packages / Artifacts |
| :--- | :--- | :--- | :--- |
| [0001](./0001-active-active-ha-and-ram-peer-mesh.md) | Active-Active HA Split & `:8444` TLS 1.3 Peer RAM Mesh | Accepted | `internal/attest`, `internal/peer`, `cmd/karinokagi` |
| [0002](./0002-four-layer-admission-and-vap-cel-hardening.md) | 4-Layer Pod Admission, VAP CEL Subresource Guard & Strict JSON Anti-Smuggling | Accepted | `internal/admission`, `deploy/helm/templates/` |
| [0003](./0003-out-of-band-hook-attestation-and-tokenreview-identity.md) | Out-of-Band Harness Hook Attestation & Server-Side `TokenReview` Identity Binding | Accepted | `internal/identity`, `internal/attest`, `deploy/hooks/` |
| [0004](./0004-multi-backend-policy-rendering-and-deterministic-validation.md) | Multi-Backend Policy Rendering & 5-Stage Deterministic Pre-Review Validation | Accepted | `internal/policy`, `internal/validation`, `internal/config` |
| [0005](./0005-dual-review-engines-and-hardened-human-channels.md) | Dual Review Engines (LLM & Human) & Hardened 6-Channel Notification Plane | Accepted | `internal/review/{llm,human,notifier}` |
| [0006](./0006-reconciler-lifecycle-confirmed-deletion-and-domain-migration.md) | Reconciler Lifecycle, Confirmed Deletion Gating & Domain Migration Readiness | Accepted | `internal/controller`, `internal/mcpserver`, `api/v1alpha1` |
| [0007](./0007-go-127-closure-redaction-and-mise-supply-chain.md) | Go 1.27 Closure-Backed Secret Redaction, `mise` Single Toolchain & OCI Helm Supply Chain | Accepted | `internal/logging`, `mise.toml`, `Dockerfile`, `.github/workflows/`, `deploy/helm/` |
| [0008](./0008-stateless-streamable-http-mcp-and-verbatim-argument-hashing.md) | Stateless Streamable-HTTP MCP & Verbatim Argument Hashing | Accepted | `internal/mcpserver`, `cmd/karinokagi` |
| [0009](./0009-strict-json-anti-smuggling-across-trust-boundaries.md) | Strict JSON Anti-Smuggling Across Trust Boundaries | Accepted | `internal/admission`, `internal/mcpserver`, `internal/attest`, `internal/review/llm` |
| [0010](./0010-two-tier-ecdsa-pki-and-dns-san-only-peer-tls.md) | Two-Tier ECDSA P-256 PKI & DNS-SAN-Only Peer TLS 1.3 | Accepted — single shared PKI superseded by [0013](./0013-post-quantum-split-pki-mldsa87-baseline.md); DNS-SAN-only & rotation principles reaffirmed | `deploy/helm/templates/cert-manager.yaml`, `internal/peer`, `cmd/karinokagi` |
| [0011](./0011-helm-oci-distribution-bjw-s-common-and-offline-schema-composition.md) | Helm OCI Distribution, `bjw-s-labs/common` & Offline Schema Composition | Accepted | `deploy/helm/`, `mise.toml`, `.github/workflows/release.yaml` |
| [0012](./0012-layered-testing-and-production-faithful-kind-e2e.md) | Layered Testing & Production-Faithful `kind` E2E | Accepted | `mise.toml`, `internal/admission/vap_cel_test.go`, `deploy/hooks/test_hooks.sh`, `test/e2e/` |
| [0013](./0013-post-quantum-split-pki-mldsa87-baseline.md) | Post-Quantum Split PKI — Isolated ML-DSA-87 Webhook & Peer 2-Tier Chains on a Kubernetes 1.38+ Baseline | Accepted | `deploy/helm/`, `internal/peer`, `cmd/karinokagi`, `mise.toml`, `go.mod` |
| [0014](./0014-unified-build-abstraction-and-release-published-signing.md) | Unified `build.yaml` Build Abstraction & GitHub-Release-Driven Signing/Publishing | Accepted | `.github/workflows/`, `mise.toml` |
| [0015](./0015-continuous-dev-artifact-push-build-tags.md) | Continuous Dev-Artifact Push Under Build Tags (Amends ADR 0014) | Accepted | `.github/workflows/` |
| [0016](./0016-dev-chart-base-from-latest-release-tag.md) | Dev-Chart Base from Latest GitHub Release Tag (Amends ADR 0015) | Accepted | `.github/workflows/`, `deploy/helm/` |
