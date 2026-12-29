# ADR 0004: Multi-Backend Policy Rendering & 5-Stage Deterministic Pre-Review Validation

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §§6.1–6.2, [`REVIEWER-FOUNDATION.md`](../REVIEWER-FOUNDATION.md), [`REVIEWER-CORE.md`](../REVIEWER-CORE.md), [`ADR 0006`](./0006-reconciler-lifecycle-confirmed-deletion-and-domain-migration.md)

## Context

Kubernetes clusters run heterogeneous network policy engines (`networking.k8s.io/v1` `NetworkPolicy`, Cilium `CiliumNetworkPolicy`, and `kube-network-policies` `ClusterNetworkPolicy`), with different capabilities (native `NetworkPolicy` lacks FQDN filtering), schema rules (`+listType=set`, chunk limits, canonical masked CIDRs), and scoping primitives. Invoking a human operator or Reviewer LLM on malformed, unsupported, blocked, or unrenderable requests wastes operator attention, creates alert fatigue, and risks prompt-injecting a reviewer into approving forbidden internal/metadata egress.

## Decision

1. **Single Active `policy.Backend` Abstraction (`internal/policy/`):**
   - Toggleable via `NETWORK_POLICY_KIND=kubernetes | cilium | kube-network-policies`, sharing deterministic DNS-1123 naming (`PolicyName` with 16-hex / 64-bit namespace-salted SHA-256 suffix, `<= 63` chars), `PolicyLabels`, `ValidateLabelSelector`, `ValidateNamespace`, `ValidatePodID`, `hardenedNamespaceSelector`, and order-preserving set deduplication (`dedupPorts`, `dedupNormalizedHostnames`, `dedupCanonicalCIDRs`):
     - **`kubernetes` (`networking.k8s.io/v1` `NetworkPolicy`):** Namespaced, `SupportsFQDN() == false`, selects `<domain>/pod-id`, emits `IPBlock` / `{PodSelector, NamespaceSelector}` egress rules.
     - **`cilium` (`cilium.io/v2` `CiliumNetworkPolicy`):** Namespaced, `SupportsFQDN() == true`, explicitly scopes `EndpointSelector` with `k8s:<domain>/pod-id`, renders `ToFQDNs` (`MatchName` / `MatchPattern`) **plus** a companion `kube-system` / `k8s:k8s-app in (kube-dns, coredns)` port `53` `ANY` `L7Rules.DNS` interception rule (`wildcard` vs `strict` mode), maps pod/namespace selectors with `k8s:` prefixes, and executes upstream `Spec.DeepCopy().Sanitize()` inside `Render`.
     - **`kube-network-policies` (`policy.networking.k8s.io` `ClusterNetworkPolicy` `v1beta1` default / `v1alpha2`):** Cluster-scoped, `SupportsFQDN() == true`, binds `Subject.Pods` to **both** `kubernetes.io/metadata.name == nar.Namespace` **and** `<domain>/pod-id == podID` (preventing cross-namespace matching), chunks `DomainNames`/`Networks` by `<= 25` per peer via `slices.Chunk`.
   - **Data-Plane Anti-Smuggling & Blocked-Namespace Defense-in-Depth:** Both `Validator` Stage 2 and `policy.validateRenderInput` reject label keys starting with `io.cilium.` or `io.kubernetes.pod.` (or containing `:`) so pod selectors cannot overwrite Cilium's synthetic identity labels. All 3 backends use `hardenedNamespaceSelector` to fail closed on explicit blocked-namespace pins and embed `NotIn` exclusions for `cfg.EffectiveBlockedTargetNamespaces()` (`kubernetes.io/metadata.name` / `k8s:io.kubernetes.pod.namespace`) whenever a single unblocked namespace is not pinned, eliminating post-validation namespace-label TOCTOU gaps.
   - **Single `OwnerReference` vs. Kubernetes Multi-Owner AND-Semantics GC:** Because Kubernetes only garbage-collects an object when **all** `ownerReferences` are deleted, namespaced policies attach a **single** controller `OwnerReference` pointing to the `NetworkAccessRequest` (`BlockOwnerDeletion: false`, omitted when `nar.UID == ""` for `DryRunAll`). Pod-deletion cleanup is handled immediately by the reconciler's Pod watch and `Sweeper` (which also cleans up cluster-scoped `ClusterNetworkPolicy` by `request-uid` label).

2. **5-Stage Deterministic Pre-Review Validation Pipeline (`internal/validation/validator.go`):**
   Runs 100% in Go before any human or LLM reviewer is invoked (recording a `Denied` CR with `reviewer: code-validator` on failure):
   - **Stage 1 (Capability):** Rejects FQDN requests on `kubernetes` backend with the exact verbatim message `"FQDN/DNS based network policies are not supported by the NetworkPolicy implementation used."` (prioritized ahead of Stage 2 syntax checks).
   - **Stage 2 (Syntax & Set Uniqueness):** Trims/bounds justification (`1..2000`), validates `duration > 0`, `1..16` unique `(port, protocol)` pairs, strict ASCII multi-label DNS-1123 FQDNs / single leading `*.domain.tld` (no IDN/punycode/URLs/duplicates), canonical masked CIDRs (`pfx == pfx.Masked()`, no duplicates), valid label selectors (no Cilium synthetic keys), and valid `Namespace` / `PodID`.
   - **Stage 3 (Guardrail Blocklists):**
     - **CIDR (`(*Config).IsCIDRBlocked`):** Blocks `MinIPv4PrefixLen=8` / `MinIPv6PrefixLen=16`, RFC1918, cloud metadata/link-local (`169.254.0.0/16`, `fe80::/10`), loopback, multicast, ULA, **IPv4-mapped IPv6 (`::ffff:0:0/96`)**, and **RFC 6052 NAT64 (`64:ff9b::/96`)** (with `addr.Is4In6()` unmapped re-check), catching default/split routes (`0.0.0.0/0`, `0.0.0.0/1`, `::/0`, `::/1`) **without** putting literal `0.0.0.0/0` in `DefaultBlockedCIDRs()` so public IPs and **CGNAT `100.64.0.0/10`** (Tailscale/WireGuard VPNs) pass through to review.
     - **FQDN (`fqdnPatternsOverlap`):** Validates `BlockedFQDNPatterns` at construction, fails closed on glob errors, normalizes `**.` identically to `*.`, and performs label-by-label bidirectional glob/suffix intersection (so requesting `*.example.com` is blocked if `secret.example.com`, `api-*.example.com`, or `**.corp.example.com` is blocked).
   - **Stage 4 (Live Target-Pod Existence):** Lists matching `Namespace`s; fails closed if 0 match or if **any** matched namespace is in `EffectiveBlockedTargetNamespaces()` (blocking `namespaceSelector: {}` from touching `kube-system`/controller namespace), skips terminating unblocked namespaces, and fails closed if 0 active (`DeletionTimestamp == nil`, phase not `Succeeded`/`Failed`/`Unknown`) pods match.
   - **Stage 5 (Native Sanitizer + Server-Side `DryRunAll`):** Renders the concrete policy object (invoking Cilium `Sanitize()`) and executes `k8sClient.Create(ctx, obj, client.DryRunAll)` against `kube-apiserver` so OpenAPI schemas, CRD CEL rules, and admission controllers validate the exact object.

## Alternatives Considered

- **Re-implementing `CiliumNetworkPolicy` / `ClusterNetworkPolicy` structs locally:** High risk of schema drift and misses upstream `api.Rule.Sanitize()`. Importing only the upstream policy API packages links minimal code while guaranteeing wire compatibility.
- **Placing `0.0.0.0/0` and `::/0` directly in `DefaultBlockedCIDRs()`:** Breaks `netip.Prefix.Overlaps()` for 100% of IPv4/IPv6 traffic (caught in `reviewer-foundation` `#14`).
- **Attaching both `Pod` and `NetworkAccessRequest` in `ownerReferences`:** Breaks `kubectl delete nar` GC due to Kubernetes multi-owner AND semantics.

## Security & Operational Consequences

- **Positive:** Reviewers only see syntactically valid, policy-backend-compatible, guardrail-compliant requests; eliminates CNI synthetic-label smuggling, IPv4-in-IPv6/NAT64 metadata bypasses, wildcard FQDN blocklist bypasses, and post-validation namespace TOCTOU.
- **Trade-offs:** Stage 4 requires live `Namespace`/`Pod` list permissions (already needed by the controller's informer cache); Stage 5 adds one `DryRunAll` API round-trip per valid request.

## Implementation References

- `internal/config/config.go` (`DefaultBlockedCIDRs`, `IsCIDRBlocked`, `EffectiveBlockedTargetNamespaces`)
- `internal/policy/policy.go`, `internal/policy/kubernetes.go`, `internal/policy/cilium.go`, `internal/policy/cnp.go`
- `internal/validation/validator.go` (`Validator.Validate`, `fqdnPatternsOverlap`, `ParseDuration`)
