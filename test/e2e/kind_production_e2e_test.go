//go:build e2e

package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	ciliumapi "github.com/cilium/cilium/pkg/policy/api"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/mcpserver"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
)

const (
	defaultE2EImageRepo   = "karinokagi"
	defaultE2EImageTag    = "e2e"
	defaultE2EHelperImage = "public.ecr.aws/docker/library/python:3.12-alpine"

	prodReleaseName       = "karinokagi"
	prodControllerNS      = "karinokagi"
	prodSecretsName       = "karinokagi-e2e-secrets"
	prodPublicBaseURL     = "http://karinokagi.karinokagi.svc.cluster.local:8080"
	prodTargetOKBody      = "KARINOKAGI-TARGET-OK"
	prodForgedPodID       = "00000000-0000-4000-8000-000000000000"
	prodReviewCSPExpected = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

// Python stdlib HTTP server responding 200 OK with prodTargetOKBody on :8080.
const targetHTTPServerScript = `
import http.server, signal, sys

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"KARINOKAGI-TARGET-OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        pass

srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
srv.serve_forever()
`

// Python stdlib webhook recorder storing raw POST bytes (base64) and signature headers.
const mockWebhookServerScript = `
import base64, http.server, json, signal, sys, threading

lock = threading.Lock()
alerts = []

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/alerts":
            with lock:
                body = json.dumps(alerts).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)

    def do_POST(self):
        if self.path != "/webhook":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        sig = self.headers.get("X-KariNoKagi-Signature-256", "")
        with lock:
            alerts.append({
                "signature": sig,
                "raw_body_b64": base64.b64encode(raw).decode("ascii"),
            })
        body = b'{"ok":true}\n'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass

srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
srv.serve_forever()
`

// Python stdlib one-shot HTTP probe executed inside the enrolled agent pod.
const agentHTTPProbeScript = `
import json, sys, urllib.error, urllib.request

target_url = sys.argv[1]
timeout_s = float(sys.argv[2])
req = urllib.request.Request(target_url, headers={"Connection": "close"}, method="GET")
try:
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        print(json.dumps({"ok": True, "status": resp.status, "body": body}))
except urllib.error.HTTPError as exc:
    body = exc.read().decode("utf-8", errors="replace")
    print(json.dumps({"ok": False, "status": exc.code, "error": str(exc), "body": body}))
except Exception as exc:
    print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}))
`

// Python stdlib attest + stateless Streamable-HTTP MCP JSON-RPC caller executed
// inside the enrolled agent pod using its kubelet-mounted projected token.
const agentAttestAndMCPScript = `
import json, sys, urllib.error, urllib.request

attest_base, mcp_base, tool_name, args_json, session_id, user_prompt = sys.argv[1:7]

with open("/var/run/secrets/karinokagi/token", "r", encoding="utf-8") as fh:
    token = fh.read().strip()

tool_input = json.loads(args_json)
attest_payload = {
    "tool_name": tool_name,
    "tool_input": tool_input,
    "session_id": session_id,
}
if user_prompt:
    attest_payload["user_prompt"] = user_prompt

attest_req = urllib.request.Request(
    attest_base.rstrip("/") + "/api/v1/attest",
    data=json.dumps(attest_payload).encode("utf-8"),
    headers={
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "Connection": "close",
    },
    method="POST",
)
try:
    with urllib.request.urlopen(attest_req, timeout=15) as resp:
        attest_resp = json.loads(resp.read().decode("utf-8"))
except urllib.error.HTTPError as exc:
    err_body = exc.read().decode("utf-8", errors="replace")
    sys.stderr.write(f"attest HTTP {exc.code}: {err_body}\n")
    sys.exit(2)

attest_id = attest_resp["attestation_id"]
mcp_args = dict(tool_input)
mcp_args["_attestation_id"] = attest_id

rpc_req = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
        "name": tool_name,
        "arguments": mcp_args,
    },
}

mcp_req = urllib.request.Request(
    mcp_base.rstrip("/") + "/mcp",
    data=json.dumps(rpc_req).encode("utf-8"),
    headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Connection": "close",
    },
    method="POST",
)

def extract_rpc_response(resp):
    ctype = (resp.headers.get("Content-Type") or "").lower()
    if "text/event-stream" in ctype:
        data_lines = []
        found = None
        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if line == "":
                if data_lines:
                    candidate = "\n".join(data_lines)
                    data_lines = []
                    try:
                        msg = json.loads(candidate)
                        if isinstance(msg, dict) and msg.get("id") == 1:
                            found = msg
                    except Exception:
                        pass
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
        if data_lines and found is None:
            candidate = "\n".join(data_lines)
            msg = json.loads(candidate)
            if isinstance(msg, dict) and msg.get("id") == 1:
                found = msg
        if found is None:
            raise RuntimeError("SSE stream closed without JSON-RPC id=1 response")
        return found
    return json.loads(resp.read().decode("utf-8"))

try:
    with urllib.request.urlopen(mcp_req, timeout=150) as resp:
        rpc_resp = extract_rpc_response(resp)
except urllib.error.HTTPError as exc:
    err_body = exc.read().decode("utf-8", errors="replace")
    sys.stderr.write(f"mcp HTTP {exc.code}: {err_body}\n")
    sys.exit(3)

print(json.dumps(rpc_resp))
`

type recordedWebhookAlert struct {
	Signature  string `json:"signature"`
	RawBodyB64 string `json:"raw_body_b64"`
}

type agentProbeResult struct {
	OK     bool   `json:"ok"`
	Status int    `json:"status"`
	Body   string `json:"body"`
	Error  string `json:"error"`
}

type jsonRPCMCPResponse struct {
	Result *struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// TestKindProductionClusterE2E proves KariNoKagi end-to-end on a production-faithful
// multi-node kind Kubernetes cluster (K8s 1.38+) with Cilium eBPF CNI, the isolated
// split-PKI cert-manager 2-tier ML-DSA-87 webhook (:8443) + peer (:8444) chains
// (ADR 0013, cert-manager v1.22+ MLDSAPrivateKeys), Helm deployment, PSA restricted
// enforcement, 2-replica HA peer RAM mesh on :8444,
// live MutatingAdmissionWebhook + ValidatingAdmissionPolicy enforcement, real in-pod
// projected ServiceAccount token attestation, human approval unlocking real L3/L4
// network packets, zero secret/user_prompt leakage in CRs & controller logs, revocation
// re-blocking data-plane traffic, and single-replica HA failover.
//
// Set KIND_PROD_E2E=1 (with KIND_E2E=1 and KIND_REUSE_CLUSTER=1 pointing to a
// Cilium + cert-manager kind cluster) to execute this suite.
func TestKindProductionClusterE2E(t *testing.T) {
	if os.Getenv("KIND_PROD_E2E") != "1" {
		t.Skip("skipping production kind E2E (set KIND_PROD_E2E=1 on a Cilium + cert-manager kind cluster)")
	}

	kindBin := mustLookPath(t, "kind")
	kubectlBin := mustLookPath(t, "kubectl")
	helmBin := mustLookPath(t, "helm")

	imageRepo := envOrDefault("E2E_IMAGE_REPO", defaultE2EImageRepo)
	imageTag := envOrDefault("E2E_IMAGE_TAG", defaultE2EImageTag)
	helperImage := envOrDefault("E2E_HELPER_IMAGE", defaultE2EHelperImage)

	kubeconfigPath := acquireKindCluster(t, kindBin, true)

	restCfg, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		t.Fatalf("load kind kubeconfig %s: %v", kubeconfigPath, err)
	}
	clientset, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		t.Fatalf("create kubernetes clientset: %v", err)
	}

	scheme := runtime.NewScheme()
	if err := policy.AddToScheme(scheme); err != nil {
		t.Fatalf("policy.AddToScheme: %v", err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("corev1.AddToScheme: %v", err)
	}
	if err := discoveryv1.AddToScheme(scheme); err != nil {
		t.Fatalf("discoveryv1.AddToScheme: %v", err)
	}
	if err := admissionregistrationv1.AddToScheme(scheme); err != nil {
		t.Fatalf("admissionregistrationv1.AddToScheme: %v", err)
	}
	if err := policyv1.AddToScheme(scheme); err != nil {
		t.Fatalf("policyv1.AddToScheme: %v", err)
	}
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatalf("coordinationv1.AddToScheme: %v", err)
	}

	k8sClient, err := client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create controller-runtime client: %v", err)
	}

	ctx := context.Background()
	suffix := mustUUIDv4()[:8]
	agentNS := "knk-prod-agent-" + suffix
	targetNS := "knk-prod-target-" + suffix
	helperNS := "knk-prod-helper-" + suffix
	plainNS := "knk-prod-plain-" + suffix
	webhookSecret := "whsec-prod-kind-" + mustUUIDv4()
	sentinelPrompt := "SENTINEL-PROD-PROMPT-" + mustUUIDv4()

	// Ensure clean teardown (and rich diagnostics if any assertion fails) so
	// TestKindClusterE2E and TestKindProductionClusterE2E never interfere under -shuffle=on.
	t.Cleanup(func() {
		if t.Failed() {
			dumpProdDiagnostics(t, kubectlBin, kubeconfigPath, agentNS, targetNS, helperNS)
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		_ = exec.CommandContext(cleanupCtx, helmBin, "--kubeconfig", kubeconfigPath, //nolint:gosec // helm resolved via LookPath
			"uninstall", prodReleaseName, "--namespace", prodControllerNS, "--ignore-not-found").Run()
		for _, ns := range []string{agentNS, targetNS, helperNS, plainNS, prodControllerNS} {
			_ = exec.CommandContext(cleanupCtx, kubectlBin, "--kubeconfig", kubeconfigPath, //nolint:gosec // kubectl resolved via LookPath
				"delete", "namespace", ns, "--ignore-not-found", "--wait=false").Run()
		}
		for _, res := range []string{
			"mutatingwebhookconfiguration/karinokagi-pod-mutator",
			"validatingadmissionpolicy/karinokagi-pod-enrollment-guard",
			"validatingadmissionpolicybinding/karinokagi-pod-enrollment-guard",
		} {
			_ = exec.CommandContext(cleanupCtx, kubectlBin, "--kubeconfig", kubeconfigPath, //nolint:gosec // kubectl resolved via LookPath
				"delete", res, "--ignore-not-found").Run()
		}
	})

	// Remove any stale non-Helm admission objects if a previous test left them behind.
	runKubectl(t, kubectlBin, kubeconfigPath,
		"delete", "validatingadmissionpolicy/karinokagi-pod-enrollment-guard",
		"validatingadmissionpolicybinding/karinokagi-pod-enrollment-guard",
		"--ignore-not-found")

	// 1. Create namespaces (including PSA restricted on karinokagi & workload namespaces).
	psaRestricted := map[string]string{
		"pod-security.kubernetes.io/enforce":         "restricted",
		"pod-security.kubernetes.io/enforce-version": "latest",
		"pod-security.kubernetes.io/audit":           "restricted",
		"pod-security.kubernetes.io/audit-version":   "latest",
		"pod-security.kubernetes.io/warn":            "restricted",
		"pod-security.kubernetes.io/warn-version":    "latest",
	}

	ensureNamespace(t, ctx, k8sClient, prodControllerNS, psaRestricted)
	agentNSLabels := map[string]string{
		"karinokagi.jjgadgets.tech/enabled": "true",
	}
	for k, v := range psaRestricted {
		agentNSLabels[k] = v
	}
	ensureNamespace(t, ctx, k8sClient, agentNS, agentNSLabels)
	ensureNamespace(t, ctx, k8sClient, targetNS, psaRestricted)
	ensureNamespace(t, ctx, k8sClient, helperNS, psaRestricted)
	ensureNamespace(t, ctx, k8sClient, plainNS, psaRestricted)

	// Create pre-existing Secret (proving existingSecret works with zero plaintext secrets in Helm values).
	secretObj := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      prodSecretsName,
			Namespace: prodControllerNS,
		},
		Type: corev1.SecretTypeOpaque,
		StringData: map[string]string{
			"WEBHOOK_SECRET": webhookSecret,
		},
	}
	if err := k8sClient.Create(ctx, secretObj); err != nil {
		if apierrors.IsAlreadyExists(err) {
			if updErr := k8sClient.Update(ctx, secretObj); updErr != nil {
				t.Fatalf("update existingSecret %s: %v", prodSecretsName, updErr)
			}
		} else {
			t.Fatalf("create existingSecret %s: %v", prodSecretsName, err)
		}
	}

	// Deploy in-cluster mock-webhook recorder and target HTTP server.
	deployPythonServerPodAndService(t, ctx, k8sClient, helperNS, "mock-webhook", "mock-webhook", helperImage, mockWebhookServerScript, "/healthz")
	deployPythonServerPodAndService(t, ctx, k8sClient, targetNS, "target-http", "target-svc", helperImage, targetHTTPServerScript, "/")
	waitForPodReady(t, kubectlBin, kubeconfigPath, helperNS, "mock-webhook", 120*time.Second)
	waitForPodReady(t, kubectlBin, kubeconfigPath, targetNS, "target-http", 120*time.Second)

	// 2. Install KariNoKagi via Helm chart from ./deploy/helm into PSA-restricted karinokagi namespace.
	valuesYAML := fmt.Sprintf(`karinokagi:
  logLevel: "debug"
  networkPolicyKind: "cilium"
  ciliumDnsRuleMode: "strict"
  authorizedSubjects:
    - %q
  reviewMode: "alert"
  reviewTimeout: "2m"
  validityMode: "ttl"
  defaultGrantTTL: "10m"
  maxGrantTTL: "30m"
  existingSecret: %q
  publicBaseURL: %q
  notifiers:
    webhook:
      url: %q
controllers:
  karinokagi:
    replicas: 2
    containers:
      karinokagi:
        image:
          repository: %q
          tag: %q
          pullPolicy: "IfNotPresent"
`,
		agentNS+":"+e2eAgentSA,
		prodSecretsName,
		prodPublicBaseURL,
		fmt.Sprintf("http://mock-webhook.%s.svc.cluster.local:8080/webhook", helperNS),
		imageRepo,
		imageTag,
	)
	valuesPath := filepath.Join(t.TempDir(), "values-prod-e2e.yaml")
	if err := os.WriteFile(valuesPath, []byte(valuesYAML), 0o600); err != nil {
		t.Fatalf("write Helm values file: %v", err)
	}

	chartDir := filepath.Join("..", "..", "deploy", "helm")
	runCmd(t, 180*time.Second, helmBin,
		"--kubeconfig", kubeconfigPath,
		"upgrade", "--install", prodReleaseName, chartDir,
		"--namespace", prodControllerNS,
		"--values", valuesPath,
		"--timeout", "5m",
	)

	// Wait for the isolated split-PKI cert-manager Certificates (ADR 0013): the
	// webhook chain (:8443) and the peer chain (:8444), each a selfsigned ->
	// root CA -> CA Issuer -> serving Certificate 2-tier chain defaulting to
	// ML-DSA-87. The KariNoKagi controller is fail-closed on missing cert
	// material (non-optional webhook-tls/peer-tls Secret mounts), so the HA
	// Deployment cannot start until all four Certificates are Ready.
	runKubectl(t, kubectlBin, kubeconfigPath, "wait", "--for=condition=Ready",
		"certificate/karinokagi-webhook-root-ca",
		"certificate/karinokagi-webhook-serving-cert",
		"certificate/karinokagi-peer-root-ca",
		"certificate/karinokagi-peer-serving-cert",
		"-n", prodControllerNS, "--timeout=180s")
	// Validate both serving TLS Secrets carry ML-DSA-87, DNS-SAN-only leaves.
	verifyCertManagerPKISecret(t, ctx, k8sClient, prodControllerNS, "karinokagi-webhook-tls",
		fmt.Sprintf("karinokagi.%s.svc", prodControllerNS))
	verifyCertManagerPKISecret(t, ctx, k8sClient, prodControllerNS, "karinokagi-peer-tls",
		fmt.Sprintf("karinokagi-peer.%s.svc", prodControllerNS))

	// Wait for HA 2-replica Deployment rollout and verify anti-affinity across 2 distinct worker nodes.
	runKubectl(t, kubectlBin, kubeconfigPath, "rollout", "status",
		"deployment/karinokagi", "-n", prodControllerNS, "--timeout=180s")

	podA, podB := waitForTwoDistinctReadyReplicas(t, ctx, k8sClient, prodControllerNS, 60*time.Second)
	t.Logf("KariNoKagi HA replicas ready: podA=%s (ip=%s, node=%s), podB=%s (ip=%s, node=%s)",
		podA.Name, podA.Status.PodIP, podA.Spec.NodeName,
		podB.Name, podB.Status.PodIP, podB.Spec.NodeName)

	// Verify PodDisruptionBudget minAvailable=1.
	var pdb policyv1.PodDisruptionBudget
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: prodControllerNS, Name: "karinokagi"}, &pdb); err != nil {
		t.Fatalf("get PodDisruptionBudget karinokagi: %v", err)
	}
	if pdb.Spec.MinAvailable == nil || pdb.Spec.MinAvailable.IntVal != 1 {
		t.Fatalf("expected PDB minAvailable=1, got %+v", pdb.Spec.MinAvailable)
	}

	// Wait for cert-manager-cainjector to inject caBundle into MutatingWebhookConfiguration.
	waitForCondition(t, 60*time.Second, "cainjector caBundle on MutatingWebhookConfiguration", func() bool {
		var mwc admissionregistrationv1.MutatingWebhookConfiguration
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: "karinokagi-pod-mutator"}, &mwc); err != nil {
			return false
		}
		return len(mwc.Webhooks) == 1 && len(mwc.Webhooks[0].ClientConfig.CABundle) > 0
	})

	// Wait for headless peer EndpointSlice to list both ready replicas.
	waitForPeerEndpointSliceReady(t, ctx, k8sClient, prodControllerNS, "karinokagi-peer", []string{podA.Status.PodIP, podB.Status.PodIP}, 60*time.Second)

	// Wait for controller Lease leader election to elect an active leader.
	waitForCondition(t, 60*time.Second, "leader election Lease holderIdentity", func() bool {
		var lease coordinationv1.Lease
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: prodControllerNS, Name: "karinokagi-leader-lock"}, &lease); err != nil {
			return false
		}
		return lease.Spec.HolderIdentity != nil && strings.TrimSpace(*lease.Spec.HolderIdentity) != ""
	})

	// Wait until ValidatingAdmissionPolicy is compiled and active on kube-apiserver.
	waitForCondition(t, 30*time.Second, "ValidatingAdmissionPolicy active on kube-apiserver", func() bool {
		probe := newHardenedPod("vap-probe-"+mustUUIDv4()[:6], plainNS, "", helperImage, []string{"python3", "-c", "pass"})
		probe.Labels = map[string]string{
			"karinokagi.jjgadgets.tech/enrolled": "true",
			"karinokagi.jjgadgets.tech/pod-id":   mustUUIDv4(),
		}
		err := k8sClient.Create(ctx, probe, client.DryRunAll)
		return apierrors.IsForbidden(err)
	})

	// 3. Live Admission Control Proofs (real kube-apiserver + real :8443 webhook + real VAP).
	// 3a. Mutating Webhook MUST reject pre-existing /var/run/secrets/karinokagi mount collision.
	collisionPod := newHardenedPod("collision-pod", agentNS, "", helperImage, []string{"python3", "-c", "pass"})
	collisionPod.Labels = map[string]string{"karinokagi.jjgadgets.tech/enrolled": "true"}
	collisionPod.Spec.Volumes = []corev1.Volume{{
		Name:         "rogue-vol",
		VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
	}}
	collisionPod.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{
		Name:      "rogue-vol",
		MountPath: config.TokenMountPath,
		ReadOnly:  true,
	}}
	if err := k8sClient.Create(ctx, collisionPod, client.DryRunAll); err == nil ||
		!strings.Contains(err.Error(), "pod-mutator.karinokagi.jjgadgets.tech") ||
		!strings.Contains(err.Error(), "collides") {
		t.Fatalf("expected pod-mutator webhook to reject /var/run/secrets/karinokagi mount collision, got err=%v", err)
	}

	// 3b. Mutating Webhook MUST reject multi-container enrolled pod without containers annotation.
	multiContainerPod := newHardenedPod("multi-container-pod", agentNS, "", helperImage, []string{"python3", "-c", "pass"})
	multiContainerPod.Labels = map[string]string{"karinokagi.jjgadgets.tech/enrolled": "true"}
	sidecar := multiContainerPod.Spec.Containers[0]
	sidecar.Name = "sidecar"
	multiContainerPod.Spec.Containers = append(multiContainerPod.Spec.Containers, sidecar)
	if err := k8sClient.Create(ctx, multiContainerPod, client.DryRunAll); err == nil ||
		!strings.Contains(err.Error(), "pod-mutator.karinokagi.jjgadgets.tech") ||
		!strings.Contains(err.Error(), "karinokagi.jjgadgets.tech/containers") {
		t.Fatalf("expected pod-mutator webhook to reject multi-container enrolled pod without karinokagi.jjgadgets.tech/containers annotation, got err=%v", err)
	}

	// 3c. VAP MUST reject unenrolled pod spoofing pod-id.
	spoofPod := newHardenedPod("spoof-pod", agentNS, "", helperImage, []string{"python3", "-c", "pass"})
	spoofPod.Labels = map[string]string{"karinokagi.jjgadgets.tech/pod-id": mustUUIDv4()}
	if err := k8sClient.Create(ctx, spoofPod, client.DryRunAll); !apierrors.IsForbidden(err) {
		t.Fatalf("expected VAP Forbidden for unenrolled pod spoofing pod-id, got %v", err)
	}

	// 3d. VAP MUST reject enrolled pod in plain (non-enabled) namespace.
	plainEnrolledPod := newHardenedPod("plain-enrolled-pod", plainNS, "", helperImage, []string{"python3", "-c", "pass"})
	plainEnrolledPod.Labels = map[string]string{
		"karinokagi.jjgadgets.tech/enrolled": "true",
		"karinokagi.jjgadgets.tech/pod-id":   mustUUIDv4(),
	}
	if err := k8sClient.Create(ctx, plainEnrolledPod, client.DryRunAll); !apierrors.IsForbidden(err) {
		t.Fatalf("expected VAP Forbidden for enrolled pod in plain namespace, got %v", err)
	}

	// 3e. Create ServiceAccount + real enrolled Agent Pod with forged pod-id and automountServiceAccountToken=false.
	agentSA := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: e2eAgentSA, Namespace: agentNS},
	}
	if err := k8sClient.Create(ctx, agentSA); err != nil {
		t.Fatalf("create agent ServiceAccount: %v", err)
	}

	agentPod := newHardenedPod("agent-pod", agentNS, e2eAgentSA, helperImage, []string{
		"python3", "-u", "-c",
		"import signal, sys, time; signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); time.sleep(3600)",
	})
	agentPod.Labels = map[string]string{
		"karinokagi.jjgadgets.tech/enrolled": "true",
		"karinokagi.jjgadgets.tech/pod-id":   prodForgedPodID,
	}
	agentPod.Spec.AutomountServiceAccountToken = ptr.To(false)

	if err := k8sClient.Create(ctx, agentPod); err != nil {
		t.Fatalf("create enrolled agent pod: %v", err)
	}

	// Verify live webhook overwrote forged pod-id with fresh RFC 4122 UUIDv4 & injected projected token.
	realPodID := agentPod.Labels["karinokagi.jjgadgets.tech/pod-id"]
	if realPodID == prodForgedPodID || !identity.IsValidUUIDv4(realPodID) {
		t.Fatalf("expected webhook to overwrite forged pod-id %q with valid UUIDv4, got %q", prodForgedPodID, realPodID)
	}
	assertInjectedProjectedToken(t, agentPod)

	// Verify VAP denies pod-id tampering on UPDATE and pods/status UPDATE (retrying on 409 Conflict).
	assertVAPRejectsPodIDTamper(t, ctx, k8sClient, client.ObjectKeyFromObject(agentPod))

	waitForPodReady(t, kubectlBin, kubeconfigPath, agentNS, agentPod.Name, 120*time.Second)

	// 4. Real Cilium eBPF Data-Plane Airgap -> Guardrail -> Cross-Replica Peer Mesh -> Approval -> Unlock -> Revoke.
	baselineCNP := buildAgentBaselineAirgapCNP(agentNS, prodControllerNS)
	if err := k8sClient.Create(ctx, baselineCNP); err != nil {
		t.Fatalf("create baseline airgap CiliumNetworkPolicy: %v", err)
	}

	targetURL := fmt.Sprintf("http://target-svc.%s.svc.cluster.local:8080/", targetNS)

	// Step A: Prove Cilium eBPF enforces default-deny airgap from inside real agent pod.
	waitForCondition(t, 30*time.Second, "Cilium eBPF baseline airgap blocks target-svc", func() bool {
		res := execAgentHTTPProbe(t, kubectlBin, kubeconfigPath, agentNS, agentPod.Name, targetURL, 2)
		return !res.OK && res.Status == 0
	})
	t.Log("Step A PASS: Cilium eBPF default-deny airgap blocked traffic to target-svc")

	// Start port-forwards for mock-webhook (alert verification) and Replica A (cross-replica human review).
	whPort, stopWHForward := startPortForward(t, kubectlBin, kubeconfigPath, helperNS, "svc/mock-webhook", 8080)
	defer stopWHForward()
	podAPort, stopPodAForward := startPortForward(t, kubectlBin, kubeconfigPath, prodControllerNS, "pod/"+podA.Name, 8080)
	defer stopPodAForward()

	httpClient := &http.Client{Timeout: 20 * time.Second}
	podAURL := fmt.Sprintf("http://%s:8080", podA.Status.PodIP)
	podBURL := fmt.Sprintf("http://%s:8080", podB.Status.PodIP)

	// Step B: Deterministic Guardrail Proof — blocked cloud metadata CIDR 169.254.169.254/32.
	blockedArgs := map[string]any{
		"justification": "Attempt cloud metadata access that deterministic guardrail must deny",
		"duration":      "5m",
		"destination": map[string]any{
			"cidr": map[string]any{"prefixes": []string{"169.254.169.254/32"}},
		},
		"ports": []map[string]any{{"port": 80, "protocol": "TCP"}},
	}
	var blockedResult mcpserver.RequestNetworkAccessResult
	execAgentAttestAndMCP(t, t.Context(), kubectlBin, kubeconfigPath, agentNS, agentPod.Name,
		podAURL, podBURL, attest.ToolRequestNetworkAccess, blockedArgs, "prod-e2e-sess-blocked", "Check metadata endpoint", &blockedResult)

	if blockedResult.Action != "deny" || blockedResult.RequestID == "" {
		t.Fatalf("expected deterministic guardrail deny for 169.254.169.254/32, got %+v", blockedResult)
	}
	var blockedNAR v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: agentNS, Name: blockedResult.RequestID}, &blockedNAR); err != nil {
		t.Fatalf("get deterministically denied NAR %s/%s: %v", agentNS, blockedResult.RequestID, err)
	}
	if blockedNAR.Status.Phase != v1alpha1.PhaseDenied || blockedNAR.Status.Reviewer != "code-validator" {
		t.Fatalf("expected Denied by code-validator, got phase=%s reviewer=%s", blockedNAR.Status.Phase, blockedNAR.Status.Reviewer)
	}
	if alerts := fetchRecordedWebhookAlerts(t, httpClient, whPort); len(alerts) != 0 {
		t.Fatalf("expected zero webhook alerts for deterministic guardrail denial, got %d", len(alerts))
	}
	t.Log("Step B PASS: Deterministic guardrail denied 169.254.169.254/32 via code-validator with zero webhook alerts")

	// Step C: Cross-Replica Active-Active Peer RAM Lookup (Attest PodA -> MCP PodB -> Review Card PodA) + Human Approval.
	targetArgs := map[string]any{
		"justification": "Query internal target-http service for production E2E verification",
		"duration":      "10m",
		"destination": map[string]any{
			"pod": map[string]any{
				"targets": []map[string]any{
					{
						"podSelector": map[string]any{
							"matchLabels": map[string]string{"app": "target-http"},
						},
						"namespaceSelector": map[string]any{
							"matchLabels": map[string]string{"kubernetes.io/metadata.name": targetNS},
						},
					},
				},
			},
		},
		"ports": []map[string]any{{"port": 8080, "protocol": "TCP"}},
	}

	type asyncMCPOutcome struct {
		result mcpserver.RequestNetworkAccessResult
		err    error
	}
	mcpCtx, cancelMCP := context.WithCancel(t.Context())
	defer cancelMCP()
	mcpCh := make(chan asyncMCPOutcome, 1)
	go func() {
		var res mcpserver.RequestNetworkAccessResult
		err := execAgentAttestAndMCPErr(mcpCtx, kubectlBin, kubeconfigPath, agentNS, agentPod.Name,
			podAURL, podBURL, attest.ToolRequestNetworkAccess, targetArgs, "prod-e2e-sess-allow", sentinelPrompt, &res)
		mcpCh <- asyncMCPOutcome{result: res, err: err}
	}()

	// Wait for leader replica to dispatch the signed webhook alert to mock-webhook.
	var recorded recordedWebhookAlert
	waitForCondition(t, 45*time.Second, "signed webhook alert from KariNoKagi leader", func() bool {
		alerts := fetchRecordedWebhookAlerts(t, httpClient, whPort)
		if len(alerts) == 0 {
			return false
		}
		recorded = alerts[0]
		return true
	})

	rawWebhookBody, err := base64.StdEncoding.DecodeString(recorded.RawBodyB64)
	if err != nil {
		t.Fatalf("decode webhook raw body: %v", err)
	}
	verifyWebhookHMAC(t, webhookSecret, rawWebhookBody, recorded.Signature)
	if strings.Contains(string(rawWebhookBody), sentinelPrompt) {
		t.Fatal("SECURITY VIOLATION: webhook payload leaked user_prompt")
	}

	var whAlert notifier.WebhookPayload
	if err := json.Unmarshal(rawWebhookBody, &whAlert); err != nil {
		t.Fatalf("unmarshal WebhookPayload: %v\nraw=%s", err, string(rawWebhookBody))
	}
	if whAlert.Namespace != agentNS || whAlert.Name == "" || whAlert.CallbackToken == "" {
		t.Fatalf("incomplete WebhookPayload: %+v", whAlert)
	}
	if !strings.HasPrefix(whAlert.ReviewCardURL, prodPublicBaseURL+"/review/") {
		t.Fatalf("unexpected ReviewCardURL %q (want prefix %q)", whAlert.ReviewCardURL, prodPublicBaseURL+"/review/")
	}
	if !strings.HasPrefix(whAlert.DecideAPIURL, prodPublicBaseURL+"/api/v1/reviews/") {
		t.Fatalf("unexpected DecideAPIURL %q (want prefix %q)", whAlert.DecideAPIURL, prodPublicBaseURL+"/api/v1/reviews/")
	}

	// Fetch HTML review card from Replica A (while user_prompt lives in Replica B's RAM -> proves :8444 peer mesh!).
	cardURL := rewriteURLHost(t, whAlert.ReviewCardURL, fmt.Sprintf("127.0.0.1:%d", podAPort))
	cardReq, err := http.NewRequestWithContext(ctx, http.MethodGet, cardURL, nil)
	if err != nil {
		t.Fatalf("build review card request: %v", err)
	}
	cardResp, err := httpClient.Do(cardReq)
	if err != nil {
		t.Fatalf("GET review card on Replica A: %v", err)
	}
	cardBodyBytes, _ := io.ReadAll(cardResp.Body)
	_ = cardResp.Body.Close()
	cardHTML := string(cardBodyBytes)

	if cardResp.StatusCode != http.StatusOK {
		t.Fatalf("GET review card on Replica A returned HTTP %d: %s", cardResp.StatusCode, cardHTML)
	}
	if got := cardResp.Header.Get("Content-Security-Policy"); got != prodReviewCSPExpected {
		t.Fatalf("Content-Security-Policy = %q, want %q", got, prodReviewCSPExpected)
	}
	if got := cardResp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}
	if got := cardResp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := cardResp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := cardResp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if !strings.Contains(cardHTML, "Captured User Prompt (Unverified — In-Pod Hook)") || !strings.Contains(cardHTML, sentinelPrompt) {
		t.Fatalf("expected Replica A review card to fetch and render cross-replica unverified captured prompt from Replica B")
	}

	// Submit human approval to Replica A.
	decideURL := rewriteURLHost(t, whAlert.DecideAPIURL, fmt.Sprintf("127.0.0.1:%d", podAPort))
	form := url.Values{
		"token":    {whAlert.CallbackToken},
		"reviewer": {"web"},
		"action":   {"allow"},
	}
	decideReq, err := http.NewRequestWithContext(ctx, http.MethodPost, decideURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build decide request: %v", err)
	}
	decideReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	decideResp, err := httpClient.Do(decideReq)
	if err != nil {
		t.Fatalf("POST decide on Replica A: %v", err)
	}
	decideBody, _ := io.ReadAll(decideResp.Body)
	_ = decideResp.Body.Close()
	if decideResp.StatusCode != http.StatusOK {
		t.Fatalf("POST decide on Replica A returned HTTP %d: %s", decideResp.StatusCode, string(decideBody))
	}

	// Prove single-use callback token replay is rejected and post-approval review card no longer renders user_prompt.
	replayReq, err := http.NewRequestWithContext(ctx, http.MethodPost, decideURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build replay decide request: %v", err)
	}
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayResp, err := httpClient.Do(replayReq)
	if err != nil {
		t.Fatalf("replay POST decide on Replica A: %v", err)
	}
	replayBody, _ := io.ReadAll(replayResp.Body)
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusForbidden && replayResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected HTTP 403/409 on replayed POST /decide callback token, got HTTP %d: %s", replayResp.StatusCode, string(replayBody))
	}

	replayCardReq, err := http.NewRequestWithContext(ctx, http.MethodGet, cardURL, nil)
	if err != nil {
		t.Fatalf("build post-approval review card request: %v", err)
	}
	replayCardResp, err := httpClient.Do(replayCardReq)
	if err != nil {
		t.Fatalf("post-approval GET review card on Replica A: %v", err)
	}
	replayCardBytes, _ := io.ReadAll(replayCardResp.Body)
	_ = replayCardResp.Body.Close()
	replayCardHTML := string(replayCardBytes)
	if replayCardResp.StatusCode == http.StatusOK {
		t.Fatalf("expected post-approval GET /review card to be rejected, got HTTP 200")
	}
	if strings.Contains(replayCardHTML, sentinelPrompt) {
		t.Fatal("SECURITY VIOLATION: post-approval GET /review response leaked user_prompt")
	}

	// Wait for in-flight MCP call on Replica B to wake up and return action="allow".
	var allowOutcome asyncMCPOutcome
	select {
	case allowOutcome = <-mcpCh:
	case <-time.After(60 * time.Second):
		t.Fatal("timed out waiting for in-flight MCP request_network_access on Replica B after approval")
	}
	if allowOutcome.err != nil {
		t.Fatalf("in-flight MCP request_network_access failed: %v", allowOutcome.err)
	}
	if allowOutcome.result.Action != "allow" || allowOutcome.result.RequestID != whAlert.Name {
		t.Fatalf("expected MCP allow for %q, got %+v", whAlert.Name, allowOutcome.result)
	}

	// Verify live NAR status & live CiliumNetworkPolicy existence + OwnerReference.
	var liveNAR v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: agentNS, Name: whAlert.Name}, &liveNAR); err != nil {
		t.Fatalf("get approved NAR %s/%s: %v", agentNS, whAlert.Name, err)
	}
	if liveNAR.Status.Phase != v1alpha1.PhaseApproved || !liveNAR.Status.PolicyApplied {
		t.Fatalf("expected Approved + PolicyApplied=true, got %+v", liveNAR.Status)
	}
	cnpName := policy.PolicyName(&liveNAR)
	var liveCNP ciliumv2.CiliumNetworkPolicy
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: agentNS, Name: cnpName}, &liveCNP); err != nil {
		t.Fatalf("expected live CiliumNetworkPolicy %s/%s: %v", agentNS, cnpName, err)
	}
	if len(liveCNP.OwnerReferences) != 1 || liveCNP.OwnerReferences[0].UID != liveNAR.UID {
		t.Fatalf("expected CiliumNetworkPolicy OwnerReference UID %s, got %+v", liveNAR.UID, liveCNP.OwnerReferences)
	}
	t.Logf("Step C PASS: Cross-replica :8444 peer mesh + human review + live CiliumNetworkPolicy %s/%s verified", agentNS, cnpName)

	// Step D: Prove real Cilium eBPF data-plane traffic to target-svc is NOW ALLOWED (HTTP 200).
	waitForCondition(t, 30*time.Second, "Cilium eBPF allows agent-pod -> target-svc HTTP 200", func() bool {
		res := execAgentHTTPProbe(t, kubectlBin, kubeconfigPath, agentNS, agentPod.Name, targetURL, 3)
		return res.OK && res.Status == http.StatusOK && strings.Contains(res.Body, prodTargetOKBody)
	})
	t.Log("Step D PASS: Real data-plane HTTP 200 succeeded from enrolled agent pod to target-svc")

	// Step E: Zero Secret & user_prompt Leakage Audit across ALL NAR CRs and BOTH controller pod logs.
	var narList v1alpha1.NetworkAccessRequestList
	if err := k8sClient.List(ctx, &narList, client.InNamespace(agentNS)); err != nil {
		t.Fatalf("list NARs in %s: %v", agentNS, err)
	}
	narJSON, err := json.Marshal(narList)
	if err != nil {
		t.Fatalf("marshal NAR list: %v", err)
	}
	for _, forbidden := range []struct {
		label string
		val   string
	}{
		{"user_prompt", sentinelPrompt},
		{"WEBHOOK_SECRET", webhookSecret},
	} {
		if strings.Contains(string(narJSON), forbidden.val) {
			t.Fatalf("SECURITY VIOLATION: %s leaked into NetworkAccessRequest CR JSON", forbidden.label)
		}
	}

	for _, pod := range []*corev1.Pod{podA, podB} {
		logs := getPodLogs(t, ctx, clientset, prodControllerNS, pod.Name)
		if strings.TrimSpace(logs) == "" {
			t.Fatalf("expected non-empty controller logs for pod %s", pod.Name)
		}
		if strings.Contains(logs, sentinelPrompt) {
			t.Fatalf("SECURITY VIOLATION: user_prompt leaked into kubectl logs of %s", pod.Name)
		}
		if strings.Contains(logs, webhookSecret) {
			t.Fatalf("SECURITY VIOLATION: WEBHOOK_SECRET leaked into kubectl logs of %s", pod.Name)
		}
	}
	t.Log("Step E PASS: Zero user_prompt and WEBHOOK_SECRET leakage across NAR CRs and both controller pod logs")

	// Step F: MCP list_active_network_access -> revoke_network_access -> CNP deleted -> Cilium eBPF re-blocks traffic.
	var activeRes mcpserver.ListActiveResult
	execAgentAttestAndMCP(t, t.Context(), kubectlBin, kubeconfigPath, agentNS, agentPod.Name,
		podAURL, podBURL, attest.ToolListActiveNetworkAccess, map[string]any{}, "prod-e2e-sess-list", "", &activeRes)
	foundActive := false
	for _, g := range activeRes.Grants {
		if g.RequestID == whAlert.Name {
			foundActive = true
			break
		}
	}
	if !foundActive {
		t.Fatalf("expected %q in list_active_network_access, got %+v", whAlert.Name, activeRes.Grants)
	}

	var revokeRes mcpserver.RevokeNetworkAccessResult
	execAgentAttestAndMCP(t, t.Context(), kubectlBin, kubeconfigPath, agentNS, agentPod.Name,
		podAURL, podBURL, attest.ToolRevokeNetworkAccess, map[string]any{"request_id": whAlert.Name}, "prod-e2e-sess-revoke", "", &revokeRes)
	if !revokeRes.Revoked || revokeRes.RequestID != whAlert.Name {
		t.Fatalf("expected revoke_network_access Revoked=true for %q, got %+v", whAlert.Name, revokeRes)
	}

	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: agentNS, Name: cnpName}, &liveCNP); !apierrors.IsNotFound(err) {
		t.Fatalf("expected CiliumNetworkPolicy %s/%s deleted after revoke, got err=%v", agentNS, cnpName, err)
	}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: agentNS, Name: whAlert.Name}, &liveNAR); err != nil {
		t.Fatalf("get revoked NAR: %v", err)
	}
	if liveNAR.Status.Phase != v1alpha1.PhaseRevoked || liveNAR.Status.PolicyApplied {
		t.Fatalf("expected Revoked + PolicyApplied=false, got %+v", liveNAR.Status)
	}

	waitForCondition(t, 30*time.Second, "Cilium eBPF re-blocks agent-pod -> target-svc after revocation", func() bool {
		res := execAgentHTTPProbe(t, kubectlBin, kubeconfigPath, agentNS, agentPod.Name, targetURL, 2)
		return !res.OK && res.Status == 0
	})
	t.Log("Step F PASS: Revocation deleted CiliumNetworkPolicy and Cilium eBPF immediately re-blocked traffic")

	// 5. HA Single-Replica Failover Proof: delete Replica A and prove Replica B serves admission + MCP without downtime.
	stopPodAForward()
	if err := k8sClient.Delete(ctx, podA); err != nil {
		t.Fatalf("delete replica podA %s: %v", podA.Name, err)
	}

	// Wait until podA is removed from Ready endpoints so we prove surviving podB handles the failover traffic.
	waitForCondition(t, 45*time.Second, "podA removed from karinokagi Service ready endpoints", func() bool {
		return !isPodIPReadyInService(ctx, k8sClient, prodControllerNS, "karinokagi", podA.Status.PodIP)
	})

	// Verify live /mutate-pod admission still succeeds via surviving replica podB.
	waitForCondition(t, 30*time.Second, "surviving replica serves /mutate-pod during HA failover", func() bool {
		failoverPod := newHardenedPod("agent-failover-probe", agentNS, e2eAgentSA, helperImage, []string{"python3", "-c", "pass"})
		failoverPod.Labels = map[string]string{
			"karinokagi.jjgadgets.tech/enrolled": "true",
			"karinokagi.jjgadgets.tech/pod-id":   prodForgedPodID,
		}
		if err := k8sClient.Create(ctx, failoverPod, client.DryRunAll); err != nil {
			return false
		}
		gotID := failoverPod.Labels["karinokagi.jjgadgets.tech/pod-id"]
		return gotID != prodForgedPodID && identity.IsValidUUIDv4(gotID)
	})

	// Verify surviving replica podB serves /api/v1/attest + /mcp list_expired_network_access.
	var expiredRes mcpserver.ListExpiredResult
	execAgentAttestAndMCP(t, t.Context(), kubectlBin, kubeconfigPath, agentNS, agentPod.Name,
		podBURL, podBURL, attest.ToolListExpiredNetworkAccess, map[string]any{"limit": 10}, "prod-e2e-sess-failover", "", &expiredRes)
	foundExpired := false
	for _, item := range expiredRes.Expired {
		if item.RequestID == whAlert.Name && item.TerminationReason == v1alpha1.TerminationReasonAgentRevoked {
			foundExpired = true
			break
		}
	}
	if !foundExpired {
		t.Fatalf("expected revoked grant %q (reason=%s) in list_expired_network_access on surviving replica, got %+v",
			whAlert.Name, v1alpha1.TerminationReasonAgentRevoked, expiredRes.Expired)
	}
	t.Log("Step 5 PASS: Single-replica HA failover served /mutate-pod and MCP list_expired_network_access cleanly")
}

func mustLookPath(t *testing.T, bin string) string {
	t.Helper()
	p, err := exec.LookPath(bin)
	if err != nil {
		t.Fatalf("required binary %q not found in PATH: %v", bin, err)
	}
	return p
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func runCmd(t *testing.T, timeout time.Duration, bin string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // binary resolved via LookPath
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %v failed: %v\n%s", filepath.Base(bin), args, err, out.String())
	}
	return out.String()
}

func ensureNamespace(t *testing.T, ctx context.Context, c client.Client, name string, labels map[string]string) {
	t.Helper()
	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: labels,
		},
	}
	err := c.Create(ctx, ns)
	if err == nil {
		return
	}
	if !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create namespace %s: %v", name, err)
	}

	var existing corev1.Namespace
	if getErr := c.Get(ctx, client.ObjectKey{Name: name}, &existing); getErr != nil {
		if apierrors.IsNotFound(getErr) {
			if createErr := c.Create(ctx, ns); createErr != nil {
				t.Fatalf("create namespace %s after disappearance: %v", name, createErr)
			}
			return
		}
		t.Fatalf("get existing namespace %s: %v", name, getErr)
	}

	if existing.DeletionTimestamp != nil {
		waitForCondition(t, 90*time.Second, fmt.Sprintf("terminating namespace %s deleted", name), func() bool {
			var check corev1.Namespace
			return apierrors.IsNotFound(c.Get(ctx, client.ObjectKey{Name: name}, &check))
		})
		if createErr := c.Create(ctx, ns); createErr != nil {
			t.Fatalf("recreate namespace %s after termination: %v", name, createErr)
		}
		return
	}

	if existing.Labels == nil {
		existing.Labels = make(map[string]string, len(labels))
	}
	for k, v := range labels {
		existing.Labels[k] = v
	}
	if updErr := c.Update(ctx, &existing); updErr != nil {
		t.Fatalf("update existing namespace %s labels: %v", name, updErr)
	}
}

func newHardenedPod(name, namespace, serviceAccount, image string, command []string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: serviceAccount,
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot: ptr.To(true),
				RunAsUser:    ptr.To(int64(65532)),
				RunAsGroup:   ptr.To(int64(65532)),
				FSGroup:      ptr.To(int64(65532)),
				SeccompProfile: &corev1.SeccompProfile{
					Type: corev1.SeccompProfileTypeRuntimeDefault,
				},
			},
			Containers: []corev1.Container{
				{
					Name:            "app",
					Image:           image,
					ImagePullPolicy: corev1.PullIfNotPresent,
					Command:         command,
					Env: []corev1.EnvVar{
						{Name: "PYTHONDONTWRITEBYTECODE", Value: "1"},
					},
					SecurityContext: &corev1.SecurityContext{
						RunAsNonRoot:             ptr.To(true),
						RunAsUser:                ptr.To(int64(65532)),
						RunAsGroup:               ptr.To(int64(65532)),
						ReadOnlyRootFilesystem:   ptr.To(true),
						AllowPrivilegeEscalation: ptr.To(false),
						Capabilities: &corev1.Capabilities{
							Drop: []corev1.Capability{"ALL"},
						},
						SeccompProfile: &corev1.SeccompProfile{
							Type: corev1.SeccompProfileTypeRuntimeDefault,
						},
					},
				},
			},
		},
	}
}

func deployPythonServerPodAndService(
	t *testing.T,
	ctx context.Context,
	c client.Client,
	namespace, podName, svcName, image, script, probePath string,
) {
	t.Helper()
	pod := newHardenedPod(podName, namespace, "", image, []string{"python3", "-u", "-c", script})
	pod.Labels = map[string]string{"app": podName}
	pod.Spec.AutomountServiceAccountToken = ptr.To(false)
	pod.Spec.Containers[0].Ports = []corev1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}}
	pod.Spec.Containers[0].ReadinessProbe = &corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{
			HTTPGet: &corev1.HTTPGetAction{
				Path: probePath,
				Port: intstr.FromInt32(8080),
			},
		},
		InitialDelaySeconds: 1,
		PeriodSeconds:       2,
		TimeoutSeconds:      2,
	}
	if err := c.Create(ctx, pod); err != nil {
		t.Fatalf("create server pod %s/%s: %v", namespace, podName, err)
	}

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      svcName,
			Namespace: namespace,
		},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": podName},
			Ports: []corev1.ServicePort{
				{
					Name:       "http",
					Port:       8080,
					TargetPort: intstr.FromInt32(8080),
					Protocol:   corev1.ProtocolTCP,
				},
			},
		},
	}
	if err := c.Create(ctx, svc); err != nil {
		t.Fatalf("create service %s/%s: %v", namespace, svcName, err)
	}
}

func waitForPodReady(t *testing.T, kubectlBin, kubeconfig, namespace, name string, timeout time.Duration) {
	t.Helper()
	runCmd(t, timeout+15*time.Second, kubectlBin,
		"--kubeconfig", kubeconfig,
		"wait", "--for=condition=Ready",
		"pod/"+name, "-n", namespace,
		"--timeout="+fmt.Sprintf("%ds", int(timeout.Seconds())),
	)
}

// verifyCertManagerPKISecret asserts an isolated split-PKI serving TLS Secret
// (ADR 0013) exists with tls.crt/tls.key/ca.crt and a DNS-SAN-only ML-DSA-87
// leaf certificate whose DNSNames include wantDNS.
func verifyCertManagerPKISecret(t *testing.T, ctx context.Context, c client.Client, namespace, secretName, wantDNS string) {
	t.Helper()
	var sec corev1.Secret
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: secretName}, &sec); err != nil {
		t.Fatalf("get TLS secret %s/%s: %v", namespace, secretName, err)
	}
	for _, key := range []string{"tls.crt", "tls.key", "ca.crt"} {
		if len(sec.Data[key]) == 0 {
			t.Fatalf("TLS secret %s/%s missing %q", namespace, secretName, key)
		}
	}
	block, _ := pem.Decode(sec.Data["tls.crt"])
	if block == nil {
		t.Fatalf("failed to decode PEM tls.crt in %s/%s", namespace, secretName)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse leaf x509 certificate: %v", err)
	}
	pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA87() {
		t.Fatalf("expected ML-DSA-87 leaf cert in %s/%s, got %T", namespace, secretName, leaf.PublicKey)
	}
	if len(leaf.IPAddresses) != 0 {
		t.Fatalf("expected DNS-SAN-only leaf cert (zero IP SANs), got IPAddresses=%v", leaf.IPAddresses)
	}
	if !slices.Contains(leaf.DNSNames, wantDNS) {
		t.Fatalf("expected leaf DNSNames to include %q, got %v", wantDNS, leaf.DNSNames)
	}
}

func waitForTwoDistinctReadyReplicas(t *testing.T, ctx context.Context, c client.Client, namespace string, timeout time.Duration) (*corev1.Pod, *corev1.Pod) {
	t.Helper()
	var readyPods []corev1.Pod
	waitForCondition(t, timeout, "2 Ready KariNoKagi pods on 2 distinct worker nodes", func() bool {
		var list corev1.PodList
		if err := c.List(ctx, &list, client.InNamespace(namespace), client.MatchingLabels{
			"app.kubernetes.io/name":       "karinokagi",
			"app.kubernetes.io/controller": "karinokagi",
		}); err != nil {
			return false
		}
		readyPods = readyPods[:0]
		for i := range list.Items {
			p := list.Items[i]
			if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning || p.Status.PodIP == "" || p.Spec.NodeName == "" {
				continue
			}
			for _, cond := range p.Status.Conditions {
				if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
					readyPods = append(readyPods, p)
					break
				}
			}
		}
		return len(readyPods) == 2 && readyPods[0].Spec.NodeName != readyPods[1].Spec.NodeName
	})

	slices.SortFunc(readyPods, func(a, b corev1.Pod) int {
		return strings.Compare(a.Name, b.Name)
	})
	for i := range readyPods {
		p := &readyPods[i]
		if len(p.Spec.Containers) == 0 {
			t.Fatalf("pod %s has no containers", p.Name)
		}
		sc := p.Spec.Containers[0].SecurityContext
		if sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot ||
			sc.RunAsUser == nil || *sc.RunAsUser != 65532 ||
			sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
			t.Fatalf("pod %s does not satisfy hardened rootless 65532 + readOnlyRootFilesystem: %+v", p.Name, sc)
		}
	}
	return readyPods[0].DeepCopy(), readyPods[1].DeepCopy()
}

func waitForPeerEndpointSliceReady(t *testing.T, ctx context.Context, c client.Client, namespace, svcName string, wantIPs []string, timeout time.Duration) {
	t.Helper()
	waitForCondition(t, timeout, "peer EndpointSlice ready with both replica IPs", func() bool {
		var list discoveryv1.EndpointSliceList
		if err := c.List(ctx, &list,
			client.InNamespace(namespace),
			client.MatchingLabels{discoveryv1.LabelServiceName: svcName},
		); err != nil {
			return false
		}
		readyIPs := make(map[string]struct{})
		for i := range list.Items {
			for _, ep := range list.Items[i].Endpoints {
				if ep.Conditions.Ready == nil || !*ep.Conditions.Ready {
					continue
				}
				for _, addr := range ep.Addresses {
					readyIPs[addr] = struct{}{}
				}
			}
		}
		for _, ip := range wantIPs {
			if _, ok := readyIPs[ip]; !ok {
				return false
			}
		}
		return true
	})
}

func isPodIPReadyInService(ctx context.Context, c client.Client, namespace, svcName, podIP string) bool {
	var list discoveryv1.EndpointSliceList
	if err := c.List(ctx, &list,
		client.InNamespace(namespace),
		client.MatchingLabels{discoveryv1.LabelServiceName: svcName},
	); err != nil {
		return true // fail safe while polling
	}
	for i := range list.Items {
		for _, ep := range list.Items[i].Endpoints {
			if ep.Conditions.Ready == nil || !*ep.Conditions.Ready {
				continue
			}
			if slices.Contains(ep.Addresses, podIP) {
				return true
			}
		}
	}
	return false
}

func assertInjectedProjectedToken(t *testing.T, pod *corev1.Pod) {
	t.Helper()
	var foundVol, foundMount bool
	for _, v := range pod.Spec.Volumes {
		if v.Name == config.TokenVolumeName && v.Projected != nil && len(v.Projected.Sources) == 1 {
			sat := v.Projected.Sources[0].ServiceAccountToken
			if sat != nil && sat.Audience == config.DefaultDomainPrefix && sat.Path == config.TokenFileName {
				foundVol = true
			}
		}
	}
	for _, vm := range pod.Spec.Containers[0].VolumeMounts {
		if vm.Name == config.TokenVolumeName && vm.MountPath == config.TokenMountPath && vm.ReadOnly {
			foundMount = true
		}
	}
	if !foundVol || !foundMount {
		t.Fatalf("expected projected %s volume & read-only mount at %s, got foundVol=%v foundMount=%v",
			config.TokenVolumeName, config.TokenMountPath, foundVol, foundMount)
	}
}

func buildAgentBaselineAirgapCNP(agentNS, controllerNS string) *ciliumv2.CiliumNetworkPolicy {
	return &ciliumv2.CiliumNetworkPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: ciliumv2.SchemeGroupVersion.String(),
			Kind:       "CiliumNetworkPolicy",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "agent-airgap-baseline",
			Namespace: agentNS,
		},
		Spec: &ciliumapi.Rule{
			Description: "Default-deny egress baseline for enrolled agent pods allowing only kube-dns (53) and karinokagi (:8080)",
			EndpointSelector: ciliumapi.NewESFromMatchRequirements(
				map[string]string{
					"k8s:karinokagi.jjgadgets.tech/enrolled": "true",
				},
				nil,
			),
			Egress: []ciliumapi.EgressRule{
				{
					EgressCommonRule: ciliumapi.EgressCommonRule{
						ToEndpoints: []ciliumapi.EndpointSelector{
							ciliumapi.NewESFromMatchRequirements(
								map[string]string{
									"k8s:io.kubernetes.pod.namespace": "kube-system",
									"k8s:k8s-app":                     "kube-dns",
								},
								nil,
							),
						},
					},
					ToPorts: ciliumapi.PortRules{
						{
							Ports: []ciliumapi.PortProtocol{
								{Port: "53", Protocol: ciliumapi.ProtoUDP},
								{Port: "53", Protocol: ciliumapi.ProtoTCP},
							},
						},
					},
				},
				{
					EgressCommonRule: ciliumapi.EgressCommonRule{
						ToEndpoints: []ciliumapi.EndpointSelector{
							ciliumapi.NewESFromMatchRequirements(
								map[string]string{
									"k8s:io.kubernetes.pod.namespace": controllerNS,
								},
								nil,
							),
						},
					},
					ToPorts: ciliumapi.PortRules{
						{
							Ports: []ciliumapi.PortProtocol{
								{Port: "8080", Protocol: ciliumapi.ProtoTCP},
							},
						},
					},
				},
			},
		},
	}
}

func execAgentHTTPProbe(t *testing.T, kubectlBin, kubeconfig, namespace, podName, targetURL string, timeoutSec int) agentProbeResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec+15)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, kubectlBin, //nolint:gosec // kubectl resolved via LookPath
		"--kubeconfig", kubeconfig,
		"exec", "-n", namespace, podName, "--",
		"python3", "-u", "-c", agentHTTPProbeScript, targetURL, fmt.Sprintf("%d", timeoutSec),
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("kubectl exec HTTP probe failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	var res agentProbeResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil {
		t.Fatalf("parse agent HTTP probe JSON %q: %v", stdout.String(), err)
	}
	return res
}

func execAgentAttestAndMCP(
	t *testing.T,
	ctx context.Context,
	kubectlBin, kubeconfig, namespace, podName, attestBase, mcpBase, toolName string,
	toolArgs map[string]any,
	sessionID, userPrompt string,
	out any,
) {
	t.Helper()
	if err := execAgentAttestAndMCPErr(ctx, kubectlBin, kubeconfig, namespace, podName, attestBase, mcpBase, toolName, toolArgs, sessionID, userPrompt, out); err != nil {
		t.Fatalf("agent attest+MCP %s failed: %v", toolName, err)
	}
}

func execAgentAttestAndMCPErr(
	parentCtx context.Context,
	kubectlBin, kubeconfig, namespace, podName, attestBase, mcpBase, toolName string,
	toolArgs map[string]any,
	sessionID, userPrompt string,
	out any,
) error {
	argsBytes, err := json.Marshal(toolArgs)
	if err != nil {
		return fmt.Errorf("marshal toolArgs: %w", err)
	}

	ctx, cancel := context.WithTimeout(parentCtx, 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, kubectlBin, //nolint:gosec // kubectl resolved via LookPath
		"--kubeconfig", kubeconfig,
		"exec", "-n", namespace, podName, "--",
		"python3", "-u", "-c", agentAttestAndMCPScript,
		attestBase, mcpBase, toolName, string(argsBytes), sessionID, userPrompt,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("kubectl exec %v (stdout=%q stderr=%q)", err, stdout.String(), stderr.String())
	}

	var rpcResp jsonRPCMCPResponse
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &rpcResp); err != nil {
		return fmt.Errorf("unmarshal JSON-RPC response %q: %w", stdout.String(), err)
	}
	if rpcResp.Error != nil {
		return fmt.Errorf("MCP JSON-RPC error %d: %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	if rpcResp.Result == nil || len(rpcResp.Result.Content) == 0 {
		return fmt.Errorf("empty MCP result: %s", stdout.String())
	}
	text := rpcResp.Result.Content[0].Text
	if rpcResp.Result.IsError {
		return fmt.Errorf("MCP tool returned error: %s", text)
	}
	if out != nil {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			return fmt.Errorf("unmarshal MCP tool output %q: %w", text, err)
		}
	}
	return nil
}

var portForwardLineRe = regexp.MustCompile(`Forwarding from 127\.0\.0\.1:(\d+) ->`)

func startPortForward(t *testing.T, kubectlBin, kubeconfig, namespace, target string, remotePort int) (int, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, kubectlBin, //nolint:gosec // kubectl resolved via LookPath
		"--kubeconfig", kubeconfig,
		"port-forward", "-n", namespace, target, fmt.Sprintf("0:%d", remotePort),
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("port-forward stdout pipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start port-forward %s/%s: %v", namespace, target, err)
	}

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			_ = cmd.Wait()
		})
	}

	portCh := make(chan int, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		sent := false
		for scanner.Scan() {
			if sent {
				continue
			}
			line := scanner.Text()
			if m := portForwardLineRe.FindStringSubmatch(line); len(m) == 2 {
				var p int
				if _, scanErr := fmt.Sscanf(m[1], "%d", &p); scanErr == nil && p > 0 {
					portCh <- p
					sent = true
				}
			}
		}
		if !sent {
			close(portCh)
		}
	}()

	select {
	case port, ok := <-portCh:
		if !ok || port <= 0 {
			stop()
			t.Fatalf("port-forward %s/%s exited before binding local port (stderr: %s)", namespace, target, stderr.String())
		}
		return port, stop
	case <-time.After(20 * time.Second):
		stop()
		t.Fatalf("timed out waiting for port-forward %s/%s (stderr: %s)", namespace, target, stderr.String())
		return 0, func() {}
	}
}

func fetchRecordedWebhookAlerts(t *testing.T, httpClient *http.Client, localPort int) []recordedWebhookAlert {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/alerts", localPort), nil)
	if err != nil {
		t.Fatalf("build /alerts request: %v", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var alerts []recordedWebhookAlert
	if err := json.NewDecoder(resp.Body).Decode(&alerts); err != nil {
		t.Fatalf("decode /alerts JSON: %v", err)
	}
	return alerts
}

func verifyWebhookHMAC(t *testing.T, secret string, rawBody []byte, gotHeader string) {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(rawBody)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(gotHeader), []byte(want)) {
		t.Fatalf("invalid X-KariNoKagi-Signature-256: got %q, want %q", gotHeader, want)
	}
}

func rewriteURLHost(t *testing.T, rawURL, newHost string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse URL %q: %v", rawURL, err)
	}
	u.Host = newHost
	return u.String()
}

func getPodLogs(t *testing.T, ctx context.Context, clientset *kubernetes.Clientset, namespace, podName string) string {
	t.Helper()
	raw, err := clientset.CoreV1().Pods(namespace).GetLogs(podName, &corev1.PodLogOptions{}).Do(ctx).Raw()
	if err != nil {
		t.Fatalf("fetch pod logs for %s/%s: %v", namespace, podName, err)
	}
	return string(raw)
}

func dumpProdDiagnostics(t *testing.T, kubectlBin, kubeconfig, agentNS, targetNS, helperNS string) {
	t.Helper()
	runDiag := func(title string, args ...string) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		full := append([]string{"--kubeconfig", kubeconfig}, args...)
		out, _ := exec.CommandContext(ctx, kubectlBin, full...).CombinedOutput() //nolint:gosec // kubectl resolved via LookPath
		t.Logf("=== DIAGNOSTICS: %s ===\n%s", title, tailLines(string(out), 80))
	}
	runDiag("core resources", "get", "nodes,pods,svc,endpointslices,pdb,validatingadmissionpolicies,mutatingwebhookconfigurations", "-A", "-o", "wide")
	runDiag("cert-manager resources", "get", "certificates,issuers", "-A", "-o", "wide")
	runDiag("networkaccessrequests", "get", "nar", "-A", "-o", "wide")
	runDiag("ciliumnetworkpolicies", "get", "cnp", "-A", "-o", "wide")
	runDiag("networkpolicies", "get", "np", "-A", "-o", "wide")
	runDiag("describe karinokagi pods", "describe", "pods", "-n", prodControllerNS)
	runDiag("karinokagi logs", "logs", "-n", prodControllerNS, "-l", "app.kubernetes.io/name=karinokagi", "--tail=120", "--all-containers")
	for _, ns := range []string{agentNS, targetNS, helperNS} {
		runDiag("describe pods in "+ns, "describe", "pods", "-n", ns)
	}
}
