# KariNoKagi — PQC PKI Migration Plan (Authoritative Spec)

> **Provenance:** This document preserves the authoritative migration spec behind [ADR 0013](./adr/0013-post-quantum-split-pki-mldsa87-baseline.md) and the PQC PKI migration commits `0c2f9d4` (ADR 0013), `d7df8d4` (Helm split PKI), `7679eaf` (Go CNSA 2.0 enforcement), and `8247dcd` (e2e + kind workflow). It is the user-referenced spec (`karinokagi-pqc-pki-migration-plan.md`) and is kept verbatim so implementation deviations and follow-ups can be audited against it. Note: the implemented CA `Secret` names are `<fullname>-webhook-ca-secret` / `<fullname>-peer-ca-secret` (see `deploy/helm/templates/_helpers.tpl`), a suffix refinement of the `karinokagi-webhook-ca` / `karinokagi-peer-ca` names sketched in Step 1.3 below.

---
# KariNoKagi Post-Quantum PKI Migration Plan

## Objective

Migrate KariNoKagi from a single shared 2-tier ECDSA P-256 PKI to **two independent 2-tier PKIs** (`webhook` and `peer`) with **ML-DSA-87 + Go 1.27.5+ + Kubernetes 1.38+** as the default baseline.

Clusters running **Kubernetes 1.37 or older (`< 1.38`)** are not built with Go 1.27 and cannot verify ML-DSA certificates on `kube-apiserver`. Operators deploying the Helm chart on those clusters must manually override webhook TLS values to **ECDSA P-521** (`algorithm: ECDSA`, `size: 521`).

---

## Target Architecture & Trust Boundaries

| TLS Path | Client → Server | Default Baseline (K8s 1.38+) | Legacy Cluster Override (K8s ≤ 1.37) |
| :--- | :--- | :--- | :--- |
| **1. Peer-to-Peer (`:8444`)** | `cmd/karinokagi` → `cmd/karinokagi` | **ML-DSA-87** (`MLDSA` / `87`) + `MLKEM1024` / `SecP384r1MLKEM1024` | **ML-DSA-87** (if cert-manager ≥ v1.22 w/ gate); override to `ECDSA` / `521` only if cert-manager < v1.22 |
| **2. Mutating Webhook (`/mutate-pod`)** | `kube-apiserver` → `cmd/karinokagi` | **ML-DSA-87** (`MLDSA` / `87`) | **Manual Helm override required:** `ECDSA` / `521` |
| **3. Controller API Client** | `cmd/karinokagi` (`client-go`) → `kube-apiserver` | Cluster-managed (do **not** restrict globally via `GODEBUG`) | Cluster-managed |

---

## Prerequisites & Toolchain Baseline

1. **Go Toolchain:** Pin **Go 1.27.5+** in `go.mod`, Dockerfiles, CI workflows, and `mise.toml` (avoids Go 1.27.4 ML-DSA middlebox interop bug and includes updated TLS 1.3 key-share ordering).
   * *FIPS note:* If `GOFIPS140` is enabled anywhere in builds, pin `GOFIPS140=v1.26.0` (do **not** use `v1.0.0` or `certified`, which disable `crypto/mldsa`).
2. **cert-manager:** Require **cert-manager v1.22+** with the `MLDSAPrivateKeys=true` feature gate enabled on **both** the controller and webhook components.
3. **Kubernetes:** Target **Kubernetes 1.38+** as the default supported baseline.

---

## Implementation Steps

### Step 1: Split the Helm Chart PKI (`./deploy/helm`)

Replace the single shared CA/Issuer with two completely isolated 2-tier chains so a compromised webhook leaf cannot authenticate as an HA peer and each chain can be configured independently.

1. **Update `values.yaml`:** Add independent `tls.webhook` and `tls.peer` configuration blocks, defaulting both to ML-DSA-87.
2. **Create Two Isolated cert-manager Chains:**
   * **Webhook chain:** `selfsigned-bootstrap` → `webhook-root-ca` (`isCA: true`) → `webhook-ca-issuer` → `webhook-serving-cert` (mounted for `/mutate-pod`). Update `MutatingWebhookConfiguration` annotation `cert-manager.io/inject-ca-from` to point strictly to `webhook-root-ca`.
   * **Peer chain:** `selfsigned-bootstrap` → `peer-root-ca` (`isCA: true`) → `peer-ca-issuer` → `peer-serving-cert` (mounted for `:8444` with headless Service DNS SANs and `server auth` + `client auth` usages).
3. **Enforce cert-manager v1.22 Key & Usage Rules on All `Certificate` Templates:** `privateKey.rotationPolicy: Always`; omit `key encipherment` from `spec.usages`; omit `signatureAlgorithm` and `encoding` when `algorithm: MLDSA`; use NEW `Secret` names (`karinokagi-webhook-tls`, `karinokagi-peer-tls`, `karinokagi-webhook-ca`, `karinokagi-peer-ca`) so upgrading existing fail-closed `replicas: 2` P-256 deployments does not collide with stale P-256 Secrets during rollout.
4. **Update Deployment Volume Mounts & CLI Flags/Env:** mount the webhook Secret and peer Secret at separate paths; `cmd/karinokagi` loads the webhook cert/key for `/mutate-pod` and the peer cert/key + peer CA bundle (`ca.crt`) for `:8444`, remaining fail-closed if either mount is missing.

### Step 2: Harden Go 1.27 TLS Configuration in `cmd/karinokagi`

1. **Do NOT set `GODEBUG=tlsauth=pq` or `GODEBUG=tlsauth=no256ecc` globally.**
2. **Enforce CNSA 2.0 in Code on `:8444` Peer `tls.Config` (Client & Server):** `MinVersion: tls.VersionTLS13`; `CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024}`; `VerifyConnection` enforcing pure ML-DSA-87 across the verified peer chain by default (preserving DNS-SAN verification). Optional safeguard: `--peer-tls-require-mldsa87=true` by default so the strict check can be relaxed to ECDSA P-521 only when explicitly configured.
3. **Webhook Server (`/mutate-pod`) `tls.Config`:** enforce `MinVersion: tls.VersionTLS13` (standard Go 1.27 defaults so both K8s 1.38 ML-DSA-87 and K8s ≤ 1.37 ECDSA P-521 clients negotiate cleanly).

### Step 3: Update Tests & CI

1. **Local Unit & Go E2E Tests:** ephemeral PKI generator uses `crypto/mldsa` (`mldsa.GenerateKey(mldsa.MLDSA87())`) for `:8444`; parameterize the `/mutate-pod` webhook test harness for ML-DSA-87 (default) and ECDSA P-521 (legacy override); negative test rejecting non-ML-DSA-87 certs on `:8444` under the default policy.
2. **Kind E2E Tests (`KIND_E2E=1`):** kind node image Kubernetes 1.38; cert-manager v1.22+ with `--feature-gates=MLDSAPrivateKeys=true` on both controller and webhook; verify out-of-the-box `helm install` with default ML-DSA-87 values; secondary check for the K8s ≤ 1.37 override (`--set tls.webhook.algorithm=ECDSA --set tls.webhook.size=521`).

### Step 4: Documentation & Upgrade Notes

1. **Update README / Chart Docs:** baseline requirements (Kubernetes 1.38+, Go 1.27.5+, cert-manager v1.22+ with `MLDSAPrivateKeys=true` on both components); explicit K8s ≤ 1.37 override snippet.
2. **Document Existing P-256 Cluster Upgrade Path:** new Secret names + clean rollout/reinstall so all `replicas: 2` pods pick up the new `peer-ca` bundle simultaneously.

---

## Verification Checklist

* [ ] `go.mod` and build images pinned to Go 1.27.5+.
* [ ] `helm template` renders two isolated 2-tier CAs (`webhook` and `peer`), both defaulting to `algorithm: MLDSA`, `size: 87`, `rotationPolicy: Always`, with no `key encipherment` usage and no `signatureAlgorithm`.
* [ ] `helm template --set tls.webhook.algorithm=ECDSA --set tls.webhook.size=521` cleanly switches only the webhook chain to ECDSA P-521 while keeping `:8444` on ML-DSA-87.
* [ ] `MutatingWebhookConfiguration` `cert-manager.io/inject-ca-from` references only the webhook CA.
* [ ] No global `GODEBUG=tlsauth=...` is set on the controller container.
* [ ] `mise run test` and `mise run e2e` pass with ML-DSA-87 peer certs and parameterized webhook certs.
* [ ] `KIND_E2E=1` passes on Kubernetes 1.38 + cert-manager v1.22+ (`MLDSAPrivateKeys=true`) with default Helm values.
