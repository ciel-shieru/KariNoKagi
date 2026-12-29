# ADR 0010: Two-Tier ECDSA P-256 PKI & DNS-SAN-Only Peer TLS 1.3

- **Status:** Accepted
- **Date:** 2026-12-29
- **Related:** [`PLAN.md`](../PLAN.md) §§2.2.2, 10.1, [`REVIEWER-FOUNDATION.md`](../REVIEWER-FOUNDATION.md), [`REVIEWER-SEC.md`](../REVIEWER-SEC.md), [`REVIEWER-W4.md`](../REVIEWER-W4.md), [`PLAN-COMMENTS.md`](../PLAN-COMMENTS.md) §§4, 6, [`ADR 0001`](./0001-active-active-ha-and-ram-peer-mesh.md)

## Context

KariNoKagi serves two TLS 1.3 endpoints from the same cert-manager-backed certificate volume (`/var/run/karinokagi/tls`):
1. `:8443` (`/mutate-pod`), called by `kube-apiserver` with `failurePolicy: Fail` and `cert-manager.io/inject-ca-from`.
2. `:8444` (internal peer RAM mesh), called replica-to-replica across `replicas >= 2` using `EndpointSlice` Pod IPs.

Two subtle PKI failure modes were identified and eliminated during Wave 1 and Wave 2 adversarial reviews:

1. **Single-tier `selfSigned` leaf rotation outage:** Issuing the serving leaf `Certificate` directly from a `selfSigned: {}` `Issuer` with `rotationPolicy: Always` makes `ca.crt == tls.crt`. When `cert-manager` rotates the leaf, `kubelet` syncs Secret volumes asynchronously across nodes (60–90s skew). During that window, Replica A serves the new leaf while Replica B's `ca.crt` still trusts only the old leaf (and `MutatingWebhookConfiguration.caBundle` lags behind), causing `:8444` peer TLS handshakes and `failurePolicy: Fail` Pod admission to fail cluster-wide.
2. **RFC 5480 ECDSA KeyUsage & Pod IP churn:** Pairing ECDSA keys with `key encipherment` violates RFC 5480 §4.2 (RSA-only usage), and putting ephemeral Pod IPs into `ipAddresses` SANs is unmaintainable in Kubernetes. Conversely, skipping TLS hostname verification (`InsecureSkipVerify: true`) destroys transport authenticity.

## Decision

1. **2-Tier ECDSA P-256 `cert-manager` PKI (`deploy/helm/templates/cert-manager.yaml`):**
   - **Tier 1 (Bootstrap & Root CA):** A namespace-scoped `selfSigned: {}` `Issuer` issues a long-lived (`caDuration: 43800h` / 5y, `caRenewBefore: 8760h` / 1y) ECDSA P-256 CA `Certificate` (`isCA: true`, `usages: [digital signature, cert sign, crl sign]`) stored in `<fullname>-ca-secret`, backing a namespace-scoped CA `Issuer` (`<fullname>-ca-issuer`).
   - **Tier 2 (Serving Leaf):** The CA `Issuer` signs a shorter-lived (`certDuration: 2160h` / 90d, `certRenewBefore: 360h` / 15d) ECDSA P-256 leaf `Certificate` (`rotationPolicy: Always`, `usages: [server auth, digital signature]` — zero `key encipherment`) stored in `<fullname>-tls` (`0440` / decimal `288`).
   - Because `ca.crt` comes from the stable Tier-1 CA, old and new leaf certificates remain mutually trusted across all replicas and `kube-apiserver` throughout the entire kubelet Secret rotation window.

2. **DNS-SAN-Only Leaf + Explicit `ServerName` Pinning over IP Dialing (`deploy/helm/templates/cert-manager.yaml`, `internal/peer/tls.go`, `internal/peer/client.go`):**
   - The serving leaf contains **DNS SANs only** (zero IP SANs):
     - `<mainSvc>.<ns>.svc`, `<mainSvc>.<ns>.svc.<clusterDomain>`
     - `<peerSvc>.<ns>.svc`, `<peerSvc>.<ns>.svc.<clusterDomain>`
     - `*.<peerSvc>.<ns>.svc`, `*.<peerSvc>.<ns>.svc.<clusterDomain>`
   - `peer.Client` dials each discovered sibling replica by validated literal `netip.ParseAddrPort` (`<podIP>:8444`) while setting `tls.Config{MinVersion: tls.VersionTLS13, ServerName: "<peerSvc>.<ns>.svc", RootCAs: pool}` (requiring non-empty `ServerName`, never `InsecureSkipVerify`).
   - `EndpointSliceDiscoverer` excludes self (by `PodName` and `POD_IP`) and drops loopback, link-local/IMDS (`169.254.169.254`), multicast, unspecified, and zoned IPs before returning targets.

3. **Zero-Downtime Hot Reloading of Both Leaf & CA (`internal/peer/tls.go`):**
   - `CertReloader` watches file identity (`os.SameFile`, `Size`, `ModTime`) on `tls.crt`, `tls.key`, and `ca.crt`, hot-reloading leaf certs via `tls.Config.GetCertificate` and rebuilding `x509.CertPool` in `ClientTLSConfig` without process restarts. If a transient reload error occurs mid-sync, it logs a warning and falls back to the last known-good cert/pool rather than crashing.
   - The webhook server (`cmd/karinokagi/app.go: buildWebhookServer`) likewise enforces `MinVersion: tls.VersionTLS13` and eagerly validates `tls.LoadX509KeyPair` at startup.

4. **Bring-Your-Own-Cert Escape Hatch (`deploy/helm/values.yaml`):**
   - Setting `karinokagi.certManager.enabled: false`, `karinokagi.certManager.tlsSecretName`, and `karinokagi.webhook.caBundle` lets operators supply an external 2-tier PKI (e.g., Vault PKI / SPIFFE) while preserving identical runtime verification.

## Alternatives Considered

- **Single-tier `selfSigned` Issuer:** Breaks HA peer mesh and webhook admission during every 60–90s kubelet Secret rotation skew.
- **Full mTLS client certificates for peer auth:** Adds client-cert SAN/CN lifecycle complexity when Kubernetes projected ServiceAccount tokens (`aud: karinokagi.jjgadgets.tech`, `expirationSeconds: 900`) verified via `TokenReview` (`peer.TokenAuthenticator`, 30s bounded SHA-256 cache) already provide strong, short-lived, K8s-native caller identity on top of TLS 1.3 server authentication.
- **`InsecureSkipVerify: true` on `:8444`:** Allows MITM on the cluster network to steal single-use attestations and RAM-only `user_prompt` payloads.

## Security & Operational Consequences

- **Positive:** Zero-downtime leaf and CA rotation across `replicas >= 2`; RFC 5480 compliant ECDSA P-256 certificates; strong TLS 1.3 server authentication against DNS SANs without maintaining Pod IP SANs; SSRF-safe peer dialing.
- **Trade-offs:** Default Helm installation requires `cert-manager` unless `karinokagi.certManager.enabled: false` with external certs is configured.

## Implementation References

- `deploy/helm/templates/cert-manager.yaml`, `deploy/helm/templates/mutatingwebhook.yaml`
- `internal/peer/tls.go` (`CertReloader`), `internal/peer/client.go` (`validatePeerAddr`, `NewClient`), `internal/peer/discovery.go` (`EndpointSliceDiscoverer`), `internal/peer/auth.go` (`TokenAuthenticator`)
- `cmd/karinokagi/app.go` (`buildWebhookServer`)
- `internal/peer/peer_test.go` (`TestDynamicTLSRotationCARotationAndDNSSANOnly`, `TestEndpointSliceDiscoveryAndSSRFBlock`), `internal/admission/vap_cel_test.go` (`TestHelmChartRenderingAndSecurityInvariants`)
