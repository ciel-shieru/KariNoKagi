# KariNoKagi

**仮の鍵** (*ka-ri no ka-gi* — literally *"temporary key"*)

A Kubernetes controller and MCP server that issues short-lived, just-in-time network egress keys to isolated AI agent pods—and automatically revokes them when the task, turn, session, or timer ends.

---

## Overview

Running autonomous AI agents inside Kubernetes creates an uncomfortable trade-off: giving agent pods open outbound internet access exposes the cluster to prompt-injection exfiltration and lateral movement, while locking them behind static default-deny network policies forces operators to hand-edit YAML every time an agent legitimately needs a package registry, API, or documentation site.

**KariNoKagi** bridges that gap. Agent pods start isolated with default-deny egress (able to reach only KariNoKagi itself). When an agent needs outbound access, it calls an MCP tool explaining **what** destination and ports it needs, **why**, and **for how long**. KariNoKagi verifies the calling pod's identity out-of-band, checks deterministic safety guardrails, collects approval from either a human operator or a reviewer LLM, applies a narrowly scoped network policy for only that pod, and cleans it up automatically when finished.

### Key Features

- **Just-in-time L3/L4 egress via MCP**: Exposes five Streamable-HTTP MCP tools (`request_network_access`, `list_active_network_access`, `list_denied_network_access`, `list_expired_network_access`, and `revoke_network_access`) strictly scoped to the calling pod.
- **Three network policy backends**: Supports `cilium` (`CiliumNetworkPolicy`, including FQDN/DNS rules), native `kubernetes` (`NetworkPolicy`), and `kube-network-policies` (`ClusterNetworkPolicy` `v1beta1`/`v1alpha2`).
- **Fail-closed 4-layer admission & caller identity**: Combines a `MutatingWebhookConfiguration` (injecting a short-lived, custom-audience projected ServiceAccount token and unique `pod-id` label) with a cluster-wide `ValidatingAdmissionPolicy` (blocking label spoofing and post-creation tampering, including on `pods/status` and `pods/ephemeralcontainers`), live `TokenReview` + Pod UID binding, and out-of-band agent harness hooks.
- **Deterministic pre-review guardrails**: Rejects dangerous targets before any human or LLM sees them—blocking RFC1918, cloud metadata, loopback, multicast, default routes, IPv4-mapped/NAT64 IPv6 bypasses, overly broad CIDR prefixes, blocked FQDNs (`*`, `localhost`, `*.localhost`, `cluster.local`, `*.cluster.local`, `*.internal`), and protected namespaces (`kube-system` and KariNoKagi's own namespace). Intentionally permits CGNAT (`100.64.0.0/10`) and validates rendered policies with server-side `DryRunAll`.
- **Dual review modes**:
  - **`alert`** *(default)*: Notifies human reviewers over **Webhook**, **ntfy**, **Matrix**, **Discord**, **Telegram**, and **Pushover**, with interactive approve/deny actions and a signed, mobile-friendly HTML review card.
  - **`llm`**: Evaluates requests with an OpenAI-compatible reviewer model (`chat_completions` or `responses` API) guided by your security posture prompt, failing closed to `deny` or escalating to `ask-human`.
- **Automatic expiry & cleanup**: Enforces `ttl`, `turn`, or `session` validity modes (always capped by `maxGrantTTL`), confirms child policy deletion on expiry, manual revocation, or Pod deletion, and expires terminal audit records after `auditRetention`.
- **Active-Active HA & RAM-only prompt handling**: Runs multiple stateless replicas (`replicas: 2` with PodDisruptionBudget and pod anti-affinity), leader-elected reconciliation/bots, and a TLS 1.3 peer mesh. User prompts are staged locally on `tmpfs` and kept strictly in RAM—never persisted to `etcd` or written to logs.

---

## Prerequisites

Before installing KariNoKagi with Helm, make sure your cluster has:

1. **Kubernetes `>= 1.31`**: Required for GA `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`) and the chart's `bjw-s-labs/common` v5.5.2 baseline.
2. **A supported network policy CNI / controller** matching your chosen `karinokagi.networkPolicyKind`:
   - `cilium` *(default)*: [Cilium](https://cilium.io/) (required if agents request FQDN/hostname destinations).
   - `kubernetes`: Any CNI that enforces standard Kubernetes `NetworkPolicy` (supports CIDR and pod/namespace destinations).
   - `kube-network-policies`: [kube-network-policies](https://github.com/kubernetes-sigs/kube-network-policies) / SIG-Network `ClusterNetworkPolicy` (`v1beta1` or `v1alpha2`).
3. **`cert-manager`**: Required by default (`karinokagi.certManager.enabled: true`) to automatically manage the 2-tier ECDSA P-256 PKI for the admission webhook and internal peer TLS 1.3 mesh. *(Optional if you set `karinokagi.certManager.enabled: false` and supply your own TLS Secret and `karinokagi.webhook.caBundle`.)*
4. **Helm v3 or v4** with OCI registry support.
5. **Sigstore `cosign`** *(optional, recommended)* to verify the signed OCI Helm chart, container image, and SPDX SBOM attestations before deploying.

---

## Installing with Helm (OCI)

KariNoKagi publishes its Helm chart and multi-arch (`linux/amd64`, `linux/arm64`) distroless container image to GitHub Container Registry (GHCR):

- **Helm Chart (OCI)**: `oci://ghcr.io/ciel-shieru/karinokagi/charts/karinokagi`
- **Container Image**: `ghcr.io/ciel-shieru/karinokagi`

### 1. Verify Chart & Image Signatures (Recommended)

Every release tag (`v*.*.*`) signs the OCI Helm chart and container image digest with keyless Sigstore `cosign` and attaches an SPDX JSON SBOM attestation. *(OCI Helm chart versions omit the leading `v`, e.g. `0.1.0`.)*

```bash
VERSION="0.1.0"
OIDC_ISSUER="https://token.actions.githubusercontent.com"
IDENTITY_REGEXP='^https://github\.com/ciel-shieru/KariNoKagi/\.github/workflows/release\.yaml@refs/tags/v'

# Verify OCI Helm chart signature and SPDX SBOM attestation
cosign verify \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  --certificate-identity-regexp "${IDENTITY_REGEXP}" \
  "ghcr.io/ciel-shieru/karinokagi/charts/karinokagi:${VERSION}"

cosign verify-attestation \
  --type spdxjson \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  --certificate-identity-regexp "${IDENTITY_REGEXP}" \
  "ghcr.io/ciel-shieru/karinokagi/charts/karinokagi:${VERSION}"

# Verify container image signature and SPDX SBOM attestation
cosign verify \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  --certificate-identity-regexp "${IDENTITY_REGEXP}" \
  "ghcr.io/ciel-shieru/karinokagi:${VERSION}"

cosign verify-attestation \
  --type spdxjson \
  --certificate-oidc-issuer "${OIDC_ISSUER}" \
  --certificate-identity-regexp "${IDENTITY_REGEXP}" \
  "ghcr.io/ciel-shieru/karinokagi:${VERSION}"
```

### 2. Create the Namespace & Secrets

Create the `karinokagi` namespace with Kubernetes Pod Security Admission set to `restricted` *(or let the chart create it with `namespace.create: true`)*, and store all notifier or LLM credentials in a Kubernetes `Secret` referenced via `karinokagi.existingSecret`. **Never put API keys or tokens inline in `values.yaml`.**

```bash
kubectl create namespace karinokagi
kubectl label namespace karinokagi \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted

# Example: create a Secret with only the credential keys for the channels you enable
kubectl -n karinokagi create secret generic karinokagi-secrets \
  --from-literal=NTFY_TOKEN="<your-ntfy-token>"
```

Supported Secret environment variable keys (injected via `envFrom` when `karinokagi.existingSecret` is set):

| Integration | Secret Keys |
| :--- | :--- |
| LLM Reviewer | `LLM_API_KEY` |
| Webhook | `WEBHOOK_SECRET` |
| ntfy | `NTFY_TOKEN` *(or `NTFY_PASSWORD` with `karinokagi.notifiers.ntfy.username`)* |
| Matrix | `MATRIX_ACCESS_TOKEN` |
| Discord | `DISCORD_BOT_TOKEN` |
| Telegram | `TELEGRAM_BOT_TOKEN` |
| Pushover | `PUSHOVER_API_TOKEN`, `PUSHOVER_USER_KEY` |

### 3. Configure `values.yaml` and Install

KariNoKagi fails closed on startup unless at least one `<namespace>:<serviceaccount>` entry is allowlisted under `karinokagi.authorizedSubjects`.

Create a minimal `values.yaml`:

```yaml
karinokagi:
  # Policy backend: cilium | kubernetes | kube-network-policies
  networkPolicyKind: cilium

  # Required (fail-closed): "<namespace>:<serviceaccount>" pairs allowed to call KariNoKagi
  authorizedSubjects:
    - "agents:my-agent"

  # Grant lifecycle: ttl | turn | session
  validityMode: ttl
  defaultGrantTTL: "15m"
  maxGrantTTL: "1h"

  # Review mode: alert (human channels) | llm (OpenAI-compatible auto-reviewer)
  reviewMode: alert
  reviewTimeout: "5m"

  # Required for signed HTML review cards and ntfy/Pushover callbacks
  publicBaseURL: "https://karinokagi.example.com"

  # Pre-existing Secret in the release namespace holding tokens/API keys
  existingSecret: "karinokagi-secrets"

  # Example human notification channel (non-secret routing config)
  notifiers:
    ntfy:
      url: "https://ntfy.example.com"
      topic: "karinokagi-reviews"
```

Install or upgrade from GHCR OCI:

```bash
helm upgrade --install karinokagi \
  oci://ghcr.io/ciel-shieru/karinokagi/charts/karinokagi \
  --version 0.1.0 \
  --namespace karinokagi \
  -f values.yaml
```

Verify the rollout, certificates, webhook, and `ValidatingAdmissionPolicy`:

```bash
kubectl -n karinokagi get deployment,pods,pdb,svc,issuer,certificate
kubectl get mutatingwebhookconfiguration,validatingadmissionpolicy,validatingadmissionpolicybinding
```

---

## Configuration Reference

All KariNoKagi settings live under `karinokagi.*` in [`deploy/helm/values.yaml`](./deploy/helm/values.yaml), while workload, service, and persistence overrides use the standard [`bjw-s-labs/common`](https://github.com/bjw-s-labs/helm-charts) v5.5.2 structure (`controllers.karinokagi`, `service`, `persistence`).

### Key `values.yaml` Options

| Key | Default | Description |
| :--- | :--- | :--- |
| `karinokagi.networkPolicyKind` | `"cilium"` | Active policy backend: `cilium`, `kubernetes`, or `kube-network-policies`. |
| `karinokagi.ciliumDnsRuleMode` | `"wildcard"` | Cilium companion `kube-dns` port 53 rule mode: `wildcard` or `strict`. |
| `karinokagi.cnpApiVersion` | `"v1beta1"` | `ClusterNetworkPolicy` API version (`v1beta1` or `v1alpha2`) for `kube-network-policies`. |
| `karinokagi.cnpTier` / `cnpPriority` | `"Admin"` / `100` | `ClusterNetworkPolicy` tier (`Admin` or `Baseline`) and priority (`0`–`1000`). |
| `karinokagi.authorizedSubjects` | `[]` *(required)* | Allowlisted `<namespace>:<serviceaccount>` subjects permitted to call MCP/attestation/lifecycle endpoints. |
| `karinokagi.domainPrefix` | `"karinokagi.jjgadgets.tech"` | Label, annotation, webhook, and projected ServiceAccount token audience prefix. |
| `karinokagi.validityMode` | `"ttl"` | Grant revocation mode: `ttl`, `turn`, or `session`. |
| `karinokagi.defaultGrantTTL` / `maxGrantTTL` | `"15m"` / `"1h"` | Default grant lifetime and hard upper bound across all validity modes. |
| `karinokagi.auditRetention` | `"24h"` | How long terminal `NetworkAccessRequest` audit CRs are kept before cleanup. |
| `karinokagi.reviewMode` | `"alert"` | Primary review engine: `alert` (human notifiers) or `llm` (OpenAI-compatible reviewer). |
| `karinokagi.reviewTimeout` | `"5m"` | Time before a `PendingReview` request fails closed to `Denied`. |
| `karinokagi.publicBaseURL` | `""` | External HTTPS URL for signed HTML review cards (required for `ntfy` and `pushover`). |
| `karinokagi.existingSecret` | `""` | Existing Kubernetes `Secret` name in the release namespace for all sensitive credentials. |
| `karinokagi.blockedCIDRs` | *(built-in)* | Override blocked destination CIDRs (defaults block RFC1918, metadata, loopback, multicast, IPv6-mapped/NAT64; CGNAT `100.64.0.0/10` is allowed). |
| `karinokagi.blockedFQDNPatterns` | *(built-in)* | Override blocked FQDN patterns (defaults block `*`, `localhost`, `*.localhost`, `cluster.local`, `*.cluster.local`, `*.internal`). |
| `karinokagi.blockedTargetNamespaces` | `[]` | Additional blocked destination namespaces (`kube-system` and KariNoKagi's own namespace are always blocked). |
| `karinokagi.certManager.enabled` | `true` | Provision 2-tier ECDSA P-256 `cert-manager` issuers and serving certificate automatically. |
| `karinokagi.webhook.failurePolicy` | `"Fail"` | Admission failure policy for the mutating pod webhook (fail-closed by default). |
| `karinokagi.validatingAdmissionPolicy.failurePolicy` | `"Fail"` | Admission failure policy for the cluster-wide `ValidatingAdmissionPolicy`. |

### Optional: LLM Auto-Reviewer (`reviewMode: llm`)

To let an OpenAI-compatible model review requests automatically—and optionally escalate uncertain or failing reviews to human notifiers via `errorFallback: ask-human`—add `LLM_API_KEY` to `karinokagi-secrets` and configure:

```yaml
karinokagi:
  reviewMode: llm
  existingSecret: "karinokagi-secrets"
  llm:
    apiMode: chat_completions # or "responses"
    baseURL: "https://api.openai.com/v1"
    model: "gpt-5.4"
    temperature: 0
    errorFallback: ask-human  # "deny" or "ask-human" ("allow" is never permitted)
    securityPosture: |
      Allow HTTPS (443/TCP) to well-known package registries and documentation hosts
      when the user prompt clearly asks to install dependencies or read docs.
      Escalate unknown hosts or non-HTTPS ports to a human reviewer.
```

---

## Enrolling Agent Pods & Harnesses

1. **Enable the agent namespace**:

   ```bash
   kubectl label namespace agents karinokagi.jjgadgets.tech/enabled=true
   ```

2. **Enroll the agent Pod** by adding the `karinokagi.jjgadgets.tech/enrolled: "true"` label and running with a ServiceAccount listed in `karinokagi.authorizedSubjects`:

   ```yaml
   apiVersion: v1
   kind: Pod
   metadata:
     name: my-agent
     namespace: agents
     labels:
       karinokagi.jjgadgets.tech/enrolled: "true"
     # Optional (multi-container pods): restrict projected token injection to specific containers
     # annotations:
     #   karinokagi.jjgadgets.tech/containers: "agent"
   spec:
     serviceAccountName: my-agent
     containers:
       - name: agent
         image: example.com/my-agent:latest
   ```

   On Pod creation, KariNoKagi's mutating webhook assigns a unique `karinokagi.jjgadgets.tech/pod-id` UUIDv4 label and mounts a short-lived, custom-audience projected ServiceAccount token at `/var/run/secrets/karinokagi/token`. The `ValidatingAdmissionPolicy` guarantees these labels cannot be spoofed or modified later.

3. **Apply a baseline default-deny egress policy** to your agent pods that allows only cluster DNS and egress to KariNoKagi (`karinokagi.karinokagi.svc:8080`).

4. **Connect your agent's MCP client and harness hooks**:
   - Point the MCP client to `http://karinokagi.karinokagi.svc:8080/mcp`.
   - Install the out-of-band harness hook for your agent runtime from [`deploy/hooks/`](./deploy/hooks/README.md) (ready-to-use configs and plugins are provided for **Claude Code**, **Qwen Code**, **Codex**, **DeepSeek Harness**, **Hermes Agent**, and **OpenCode**). The hook stages user prompts locally on `tmpfs`, attests tool calls out-of-band, and triggers `/api/v1/lifecycle/turn-end` and `/api/v1/lifecycle/session-end` revocation automatically.

---

## Attributions

KariNoKagi builds upon the work of these open-source projects:

- [bjw-s-labs/helm-charts](https://github.com/bjw-s-labs/helm-charts) (`common` library chart)
- [Kubernetes](https://kubernetes.io/) & [controller-runtime](https://github.com/kubernetes-sigs/controller-runtime)
- [Cilium](https://github.com/cilium/cilium)
- [Kubernetes SIG-Network `network-policy-api`](https://github.com/kubernetes-sigs/network-policy-api)
- [Model Context Protocol Go SDK](https://github.com/modelcontextprotocol/go-sdk)
- [caarlos0/env](https://github.com/caarlos0/env)
- [spf13/pflag](https://github.com/spf13/pflag)
- [coder/websocket](https://github.com/coder/websocket)
- [cert-manager](https://cert-manager.io/)
- [mise](https://mise.jdx.dev/)
- [Sigstore `cosign`](https://github.com/sigstore/cosign)
- [Anchore `syft`](https://github.com/anchore/syft)

## License

Licensed under the [MIT License](./LICENSE).