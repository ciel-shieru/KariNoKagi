# ADR 0002: 4-Layer Pod Admission, VAP CEL Subresource Guard & Strict JSON Anti-Smuggling

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §3, [`REVIEWER-FOUNDATION.md`](../REVIEWER-FOUNDATION.md), [`REVIEWER-SEC.md`](../REVIEWER-SEC.md), [`ADR 0003`](./0003-out-of-band-hook-attestation-and-tokenreview-identity.md)

## Context

KariNoKagi grants network egress by selecting pods via an immutable per-pod UUID label (`karinokagi.jjgadgets.tech/pod-id`) and authenticating pods via a projected ServiceAccount token scoped to audience `karinokagi.jjgadgets.tech`. Because attackers or misconfigured manifests may control Pod specs, labels, or subresource patches, four admission threats must be closed fail-closed:

1. **Pod-ID spoofing & post-creation hijacking:** An unenrolled pod could pre-set another pod's `pod-id` (bypassing a webhook `objectSelector`), or a principal could mutate `enrolled`/`pod-id` via `kubectl label` or `pods/status` / `pods/ephemeralcontainers` subresource `UPDATE`s.
2. **Volume/mount shadowing:** A pod spec could pre-define volume `karinokagi-token` or mount an overlapping path (ancestor, equal, descendant, relative path, or `VolumeDevices`) to intercept or obscure `/var/run/secrets/karinokagi/token`.
3. **Multi-container privilege leakage:** In sidecar/multi-container pods, injecting the projected token into untrusted sidecars lets a compromised sidecar impersonate the agent container.
4. **JSON parser differentials:** Go's `encoding/json` accepts duplicate keys and case-folded field names (`"VolumeMounts"` overwriting `"volumeMounts"`), enabling collision checks on decoded structs to be bypassed while the colliding entry remains in raw Pod JSON.

## Decision

Enforce a **4-layer defense-in-depth admission & identity architecture**:

1. **Layer 1 — Mutating Webhook + Cluster-Wide `ValidatingAdmissionPolicy` (VAP):**
   - `MutatingWebhookConfiguration` (`failurePolicy: Fail`, `reinvocationPolicy: Never`, `sideEffects: None`, `CREATE` on `v1/pods`) scopes via `namespaceSelector: { enabled: "true" }` and `objectSelector: { enrolled: "true" }` so system and controller pods never call the webhook (preventing bootstrap deadlocks). `PodMutator` unconditionally overwrites `<domain>/pod-id` with a fresh `crypto/rand` lowercase RFC 4122 UUIDv4.
   - Cluster-wide `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`, `failurePolicy: Fail`, `validationActions: ["Deny"]`) runs in-process inside `kube-apiserver` across **all** namespaces and **all** pods on `CREATE` and `UPDATE` of `pods` **plus** `UPDATE` of `pods/status` and `pods/ephemeralcontainers` (closing subresource label-tampering bypasses). Its 5 nil-safe CEL rules enforce: enabled namespace required when `enrolled == "true"`; `pod-id` forbidden when `enrolled != "true"`; strict lowercase UUIDv4 regex required when `enrolled == "true"`; and exact presence+value immutability of both `enrolled` and `pod-id` across `UPDATE`s.
2. **Layer 2 — Namespace Gate & Deployer-Immutable `AUTHORIZED_SUBJECTS`:**
   - Only cluster admins label namespaces `enabled: "true"`, bounding Cilium identity allocation, and KariNoKagi enforces a controller-configured `(namespace, serviceAccount)` allowlist post-`TokenReview`.
3. **Layer 3 — Server-Side `TokenReview` UID→`pod-id` Binding:** (detailed in [ADR 0003](./0003-out-of-band-hook-attestation-and-tokenreview-identity.md)).
4. **Layer 4 — Split-Trust Mounting, Strict Path/Device Collision Checks & Strict JSON Anti-Smuggling (`internal/admission`):**
   - **Strict JSON parser (`internal/admission/strict_json.go`):** `decodeStrictJSONMap` enforces `utf8.Valid`, single root JSON object, depth `<= 64`, zero duplicate exact keys across every nested object, and no trailing tokens (`UseNumber()`). `validateAdmissionReviewSchemaKeys` and `validatePodSchemaKeys` reject case-folded Kubernetes schema aliases on structural objects while allowing mixed-case user keys in `metadata.labels`/`annotations`. Mutations apply directly to the raw `map[string]any` passed to `PatchResponseFromRaw(req.Object.Raw, mutatedRawJSON)`, preserving unknown fields and exact integers.
   - **Collision fail-close:** Rejects any existing `karinokagi-token` volume/mount/device name and any `VolumeMounts` (`mountPath`) or `VolumeDevices` (`devicePath`) across `Containers`, `InitContainers`, and `EphemeralContainers` that is empty, relative (non-`/`-prefixed), whitespace-padded, contains ASCII control chars, or whose cleaned path equals, is an ancestor of, or is a descendant of `/var/run/secrets/karinokagi`.
   - **Split-trust selection:** Single-container pods auto-mount unless `<domain>/containers` is set (in which case it must match); multi-container pods **require** an explicit, duplicate-free `<domain>/containers` annotation naming valid containers; `initContainers` never receive the token unless explicitly listed in `<domain>/init-containers`.
   - **Strict HTTP envelope:** `NewHTTPHandler` requires `POST`, `application/json`, `MaxAdmissionBodyBytes` (3 MiB), exact `apiVersion: admission.k8s.io/v1` + `kind: AdmissionReview`, `Cache-Control: no-store`, panic recovery without echoing panic strings, and fail-closed `Allowed: false` on every error.

## Alternatives Considered

- **Webhook-only validation (no `ValidatingAdmissionPolicy`):** If an attacker creates an unenrolled pod with a forged `pod-id` or runs `kubectl label` on a running pod, a scoped `MutatingWebhook` never even sees the request. Using Kubernetes-native in-process CEL VAP guarantees zero-latency, zero-deadlock cluster-wide enforcement.
- **Standard `encoding/json.Unmarshal` into `corev1.Pod`:** Vulnerable to duplicate-key and case-folded field smuggling (`"volumeMounts"` vs `"VolumeMounts"`), as demonstrated in `reviewer-sec` Round 1 (`#32`).
- **Mounting token into all containers by default:** Violates least privilege in multi-container pods (e.g., logging/proxy/MCP sidecars).

## Security & Operational Consequences

- **Positive:** Eliminates `pod-id` spoofing, subresource label tampering, JSON smuggling, relative mount bypasses, and sidecar token theft; real Kubernetes CEL evaluation is continuously tested in `internal/admission/vap_cel_test.go` against the shipped VAP manifest.
- **Trade-offs:** Requires Kubernetes `>= 1.31` (GA `ValidatingAdmissionPolicy` and `namespaceObject`); multi-container pods must explicitly declare `<domain>/containers`.

## Implementation References

- `internal/admission/mutator.go` (`PodMutator`, `pathsCollide`, `checkVolumeAndMountCollisions`), `internal/admission/strict_json.go` (`decodeStrictJSONMap`, `validatePodSchemaKeys`), `internal/admission/http.go` (`NewHTTPHandler`)
- `internal/admission/vap_cel_test.go`, `internal/admission/mutator_test.go`
- `deploy/helm/templates/mutatingwebhook.yaml`, `deploy/helm/templates/validatingadmissionpolicy.yaml` (migrated from `deploy/base/` in Wave 4)
