//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/controller"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/validation"
)

// TestKindClusterE2E exercises KariNoKagi's CRD OpenAPI + CEL validation,
// cluster-wide ValidatingAdmissionPolicy enforcement on Pod CREATE / UPDATE /
// pods/status, real projected ServiceAccount TokenRequest + TokenReview, and
// real NARReconciler + LifecycleManager NetworkPolicy reconciliation against a
// live kind Kubernetes cluster.
//
// Set KIND_E2E=1 to require the live cluster (fail hard if kind cannot start).
// Without KIND_E2E=1, the test skips cleanly if Docker/cgroup restrictions
// prevent kind from booting a control-plane node in the current sandbox.
func TestKindClusterE2E(t *testing.T) {
	requireKind := os.Getenv("KIND_E2E") == "1"

	kindBin, err := exec.LookPath("kind")
	if err != nil {
		if requireKind {
			t.Fatalf("KIND_E2E=1 set, but kind binary not found in PATH: %v", err)
		}
		t.Skipf("skipping live kind cluster E2E (set KIND_E2E=1 to require): kind not in PATH: %v", err)
	}
	kubectlBin, err := exec.LookPath("kubectl")
	if err != nil {
		if requireKind {
			t.Fatalf("KIND_E2E=1 set, but kubectl binary not found in PATH: %v", err)
		}
		t.Skipf("skipping live kind cluster E2E (set KIND_E2E=1 to require): kubectl not in PATH: %v", err)
	}

	kubeconfigPath := acquireKindCluster(t, kindBin, requireKind)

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
	k8sClient, err := client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create controller-runtime client: %v", err)
	}

	// 1. Apply real repo CRD and Helm-rendered ValidatingAdmissionPolicy manifests.
	crdPath := filepath.Join("..", "..", "deploy", "helm", "crds", "karinokagi.jjgadgets.tech_networkaccessrequests.yaml")
	vapPath := filepath.Join(t.TempDir(), "validatingadmissionpolicy.yaml")
	if err := os.WriteFile(vapPath, renderHelmVAPManifest(t), 0o600); err != nil {
		t.Fatalf("write rendered VAP manifest: %v", err)
	}
	runKubectl(t, kubectlBin, kubeconfigPath, "apply", "-f", crdPath)
	runKubectl(t, kubectlBin, kubeconfigPath, "wait", "--for=condition=Established", "crd/networkaccessrequests.karinokagi.jjgadgets.tech", "--timeout=60s")
	runKubectl(t, kubectlBin, kubeconfigPath, "apply", "-f", vapPath)
	t.Cleanup(func() {
		delCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = exec.CommandContext(delCtx, kubectlBin, "--kubeconfig", kubeconfigPath, "delete", "--ignore-not-found", "-f", vapPath).Run() //nolint:gosec // kubectl resolved via LookPath
	})

	ctx := context.Background()
	enabledNSName := "knk-e2e-enabled-" + mustUUIDv4()[:8]
	plainNSName := "knk-e2e-plain-" + mustUUIDv4()[:8]

	createNS := func(name string, labels map[string]string) {
		t.Helper()
		ns := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   name,
				Labels: labels,
			},
		}
		if err := k8sClient.Create(ctx, ns); err != nil {
			t.Fatalf("create namespace %s: %v", name, err)
		}
		t.Cleanup(func() {
			_ = k8sClient.Delete(context.Background(), ns)
		})
	}
	createNS(enabledNSName, map[string]string{"karinokagi.jjgadgets.tech/enabled": "true"})
	createNS(plainNSName, nil)

	// Wait until kube-apiserver compiles & enforces the ValidatingAdmissionPolicy.
	waitForCondition(t, 15*time.Second, "ValidatingAdmissionPolicy active on kube-apiserver", func() bool {
		probe := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "vap-probe-" + mustUUIDv4()[:6],
				Namespace: plainNSName,
				Labels: map[string]string{
					"karinokagi.jjgadgets.tech/enrolled": "true",
					"karinokagi.jjgadgets.tech/pod-id":   mustUUIDv4(),
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "registry.k8s.io/pause:3.10"}},
			},
		}
		err := k8sClient.Create(ctx, probe, client.DryRunAll)
		return apierrors.IsForbidden(err)
	})

	// 2. Verify live kube-apiserver ValidatingAdmissionPolicy enforcement.
	validPodID := mustUUIDv4()

	// 2a. Unenrolled pod spoofing pod-id must be denied on CREATE.
	spoofedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "spoof-pod",
			Namespace: enabledNSName,
			Labels:    map[string]string{"karinokagi.jjgadgets.tech/pod-id": validPodID},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "registry.k8s.io/pause:3.10"}},
		},
	}
	if err := k8sClient.Create(ctx, spoofedPod, client.DryRunAll); !apierrors.IsForbidden(err) {
		t.Fatalf("expected VAP Forbidden for unenrolled pod spoofing pod-id, got %v", err)
	}

	// 2b. Enrolled pod with invalid pod-id must be denied on CREATE.
	badUUIDPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "bad-uuid-pod",
			Namespace: enabledNSName,
			Labels: map[string]string{
				"karinokagi.jjgadgets.tech/enrolled": "true",
				"karinokagi.jjgadgets.tech/pod-id":   "not-a-uuid",
			},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "registry.k8s.io/pause:3.10"}},
		},
	}
	if err := k8sClient.Create(ctx, badUUIDPod, client.DryRunAll); !apierrors.IsForbidden(err) {
		t.Fatalf("expected VAP Forbidden for invalid pod-id, got %v", err)
	}

	// 2c. Create ServiceAccount + valid enrolled Pod in enabled namespace.
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: e2eAgentSA, Namespace: enabledNSName},
	}
	if err := k8sClient.Create(ctx, sa); err != nil {
		t.Fatalf("create ServiceAccount: %v", err)
	}

	agentPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "agent-live-1",
			Namespace: enabledNSName,
			Labels: map[string]string{
				"karinokagi.jjgadgets.tech/enrolled": "true",
				"karinokagi.jjgadgets.tech/pod-id":   validPodID,
			},
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: e2eAgentSA,
			Containers:         []corev1.Container{{Name: "app", Image: "registry.k8s.io/pause:3.10"}},
		},
	}
	if err := k8sClient.Create(ctx, agentPod); err != nil {
		t.Fatalf("expected valid enrolled Pod CREATE to succeed, got %v", err)
	}

	// 2d. Verify VAP denies mutating pod-id / enrolled on UPDATE AND pods/status UPDATE.
	assertVAPRejectsPodIDTamper(t, ctx, k8sClient, client.ObjectKeyFromObject(agentPod))

	// Mark Pod Running (keeping immutable labels untouched) for TokenReview + Reconciler tests.
	livePod := ensurePodRunningStatus(t, ctx, k8sClient, client.ObjectKeyFromObject(agentPod))

	// 3. Verify live kube-apiserver CRD OpenAPI + CEL validation.
	// 3a. Mismatched destinationType vs destination branch rejected by CRD CEL.
	badCELNAR := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "nar-bad-cel", Namespace: enabledNSName},
		Spec: v1alpha1.NetworkAccessRequestSpec{
			SourcePod: v1alpha1.SourcePodRef{
				Name:           livePod.Name,
				UID:            livePod.UID,
				PodID:          validPodID,
				ServiceAccount: e2eAgentSA,
			},
			PolicyKind:      v1alpha1.PolicyKindKubernetes,
			ValidityMode:    v1alpha1.ValidityModeTTL,
			Justification:   "Test CEL mismatch",
			DestinationType: v1alpha1.DestinationTypeFQDN,
			Destination: v1alpha1.DestinationSpec{
				CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"100.64.0.1/32"}},
			},
			Ports: []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
		},
	}
	if err := k8sClient.Create(ctx, badCELNAR); err == nil {
		t.Fatal("expected CRD CEL rejection for mismatched destinationType")
	}

	// 3b. Non-UUIDv4 podID rejected by CRD OpenAPI regex.
	badPodIDNAR := badCELNAR.DeepCopy()
	badPodIDNAR.Name = "nar-bad-podid"
	badPodIDNAR.Spec.DestinationType = v1alpha1.DestinationTypeCIDR
	badPodIDNAR.Spec.SourcePod.PodID = "invalid-pod-id"
	if err := k8sClient.Create(ctx, badPodIDNAR); err == nil {
		t.Fatal("expected CRD OpenAPI rejection for non-UUIDv4 sourcePod.podID")
	}

	// 3c. Multiple destination branches rejected by CRD maxProperties: 1.
	multiDestNAR := badCELNAR.DeepCopy()
	multiDestNAR.Name = "nar-multi-dest"
	multiDestNAR.Spec.DestinationType = v1alpha1.DestinationTypeCIDR
	multiDestNAR.Spec.Destination.FQDN = &v1alpha1.FQDNDestination{Hostnames: []string{"example.com"}}
	if err := k8sClient.Create(ctx, multiDestNAR); err == nil {
		t.Fatal("expected CRD OpenAPI rejection when multiple destination branches are set")
	}

	// 4. Real projected TokenRequest + TokenReview with audience karinokagi.jjgadgets.tech.
	tokReq, err := clientset.CoreV1().ServiceAccounts(enabledNSName).CreateToken(ctx, e2eAgentSA, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{
			Audiences:         []string{config.DefaultDomainPrefix},
			ExpirationSeconds: ptr.To(int64(900)),
			BoundObjectRef: &authenticationv1.BoundObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Name:       livePod.Name,
				UID:        livePod.UID,
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("ServiceAccount CreateToken: %v", err)
	}
	if tokReq.Status.Token == "" {
		t.Fatal("ServiceAccount CreateToken returned empty token")
	}

	cfg := config.DefaultConfig()
	cfg.NetworkPolicyKind = config.PolicyKindKubernetes
	cfg.AuthorizedSubjectsRaw = []string{enabledNSName + ":" + e2eAgentSA}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	attestor, err := identity.NewOutOfBandHookAttestor(
		cfg,
		clientset.AuthenticationV1().TokenReviews(),
		k8sClient,
		k8sClient,
		attest.NewMemoryStore(cfg.AttestationTTL),
	)
	if err != nil {
		t.Fatalf("NewOutOfBandHookAttestor: %v", err)
	}
	verified, err := attestor.ResolveDirectToken(ctx, tokReq.Status.Token)
	if err != nil {
		t.Fatalf("ResolveDirectToken against live kube-apiserver: %v", err)
	}
	if verified.Namespace != enabledNSName || verified.PodName != livePod.Name || verified.PodUID != livePod.UID || verified.PodID != validPodID {
		t.Fatalf("unexpected verified caller from live TokenReview: %+v", verified)
	}

	// 5. Real Validator (DryRunAll) + NARReconciler + LifecycleManager against live kube-apiserver.
	backend, err := policy.NewBackend(cfg)
	if err != nil {
		t.Fatalf("policy.NewBackend: %v", err)
	}
	val, err := validation.NewValidator(cfg, backend, k8sClient)
	if err != nil {
		t.Fatalf("validation.NewValidator: %v", err)
	}
	reconciler, err := controller.NewNARReconciler(cfg, k8sClient, backend)
	if err != nil {
		t.Fatalf("controller.NewNARReconciler: %v", err)
	}
	lifecycleMgr, err := controller.NewLifecycleManager(cfg, k8sClient, backend)
	if err != nil {
		t.Fatalf("controller.NewLifecycleManager: %v", err)
	}

	validNAR := &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nar-live-cgnat-1",
			Namespace: enabledNSName,
		},
		Spec: v1alpha1.NetworkAccessRequestSpec{
			SourcePod: v1alpha1.SourcePodRef{
				Name:           livePod.Name,
				UID:            livePod.UID,
				PodID:          validPodID,
				ServiceAccount: e2eAgentSA,
				SessionID:      "live-sess-1",
			},
			PolicyKind:      v1alpha1.PolicyKindKubernetes,
			ValidityMode:    v1alpha1.ValidityModeTTL,
			Justification:   "Live kind E2E CGNAT egress test",
			DestinationType: v1alpha1.DestinationTypeCIDR,
			Destination: v1alpha1.DestinationSpec{
				CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"100.64.0.1/32"}},
			},
			Ports: []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}},
		},
	}

	// Validate including real kube-apiserver DryRunAll.
	if err := val.Validate(ctx, validNAR); err != nil {
		t.Fatalf("Validator.Validate (including live DryRunAll) failed: %v", err)
	}

	if err := k8sClient.Create(ctx, validNAR); err != nil {
		t.Fatalf("create valid NAR on live kube-apiserver: %v", err)
	}
	validNAR.Status.Phase = v1alpha1.PhaseApproved
	validNAR.Status.Reviewer = "human:web"
	validNAR.Status.DecisionReason = "Approved in live kind E2E"
	if err := k8sClient.Status().Update(ctx, validNAR); err != nil {
		t.Fatalf("update valid NAR status to Approved: %v", err)
	}

	if _, err := reconciler.Reconcile(ctx, ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: enabledNSName, Name: validNAR.Name},
	}); err != nil {
		t.Fatalf("NARReconciler.Reconcile on live kube-apiserver: %v", err)
	}

	npName := policy.PolicyName(validNAR)
	var liveNP networkingv1.NetworkPolicy
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: enabledNSName, Name: npName}, &liveNP); err != nil {
		t.Fatalf("expected live NetworkPolicy %s/%s created: %v", enabledNSName, npName, err)
	}
	if len(liveNP.OwnerReferences) != 1 || liveNP.OwnerReferences[0].UID != validNAR.UID {
		t.Fatalf("expected NetworkPolicy OwnerReference pointing to NAR UID %s, got %+v", validNAR.UID, liveNP.OwnerReferences)
	}

	var refreshedNAR v1alpha1.NetworkAccessRequest
	if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(validNAR), &refreshedNAR); err != nil {
		t.Fatalf("get refreshed NAR: %v", err)
	}
	if !refreshedNAR.Status.PolicyApplied {
		t.Fatal("expected refreshed NAR Status.PolicyApplied=true")
	}

	// Revoke immediately via LifecycleManager and confirm real NetworkPolicy deletion.
	revoked, err := lifecycleMgr.RevokeRequest(ctx, enabledNSName, livePod.UID, validNAR.Name, v1alpha1.TerminationReasonAgentRevoked)
	if err != nil {
		t.Fatalf("LifecycleManager.RevokeRequest on live kube-apiserver: %v", err)
	}
	if revoked.Status.Phase != v1alpha1.PhaseRevoked || revoked.Status.PolicyApplied {
		t.Fatalf("expected Revoked & PolicyApplied=false, got %+v", revoked.Status)
	}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: enabledNSName, Name: npName}, &liveNP); !apierrors.IsNotFound(err) {
		t.Fatalf("expected live NetworkPolicy %s/%s deleted after revoke, got err=%v", enabledNSName, npName, err)
	}
}

func acquireKindCluster(t *testing.T, kindBin string, requireKind bool) string {
	t.Helper()

	if os.Getenv("KIND_REUSE_CLUSTER") == "1" {
		if kc := strings.TrimSpace(os.Getenv("KUBECONFIG")); kc != "" {
			return kc
		}
		clusterName := strings.TrimSpace(os.Getenv("KIND_CLUSTER_NAME"))
		if clusterName == "" {
			clusterName = "kind"
		}
		out, err := exec.Command(kindBin, "get", "clusters").CombinedOutput() //nolint:gosec // kind binary resolved via LookPath
		if err == nil && slices.Contains(strings.Split(strings.TrimSpace(string(out)), "\n"), clusterName) {
			kcPath := filepath.Join(t.TempDir(), "kubeconfig")
			cmd := exec.Command(kindBin, "export", "kubeconfig", "--name", clusterName, "--kubeconfig", kcPath) //nolint:gosec // validated clusterName
			if expOut, expErr := cmd.CombinedOutput(); expErr != nil {
				t.Fatalf("export kubeconfig for existing kind cluster %q: %v\n%s", clusterName, expErr, string(expOut))
			}
			return kcPath
		}
	}

	clusterName := "karinokagi-e2e-" + mustUUIDv4()[:8]
	kcPath := filepath.Join(t.TempDir(), "kubeconfig")

	// Always guarantee cleanup even if cluster creation times out or fails halfway.
	t.Cleanup(func() {
		delCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		_ = exec.CommandContext(delCtx, kindBin, "delete", "cluster", "--name", clusterName).Run() //nolint:gosec // kind binary resolved via LookPath
	})

	createTimeout := 45 * time.Second
	waitArg := "40s"
	if requireKind {
		createTimeout = 180 * time.Second
		waitArg = "150s"
	}

	ctx, cancel := context.WithTimeout(context.Background(), createTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, kindBin, "create", "cluster", //nolint:gosec // kind binary resolved via LookPath
		"--name", clusterName,
		"--kubeconfig", kcPath,
		"--wait", waitArg,
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		msg := fmt.Sprintf("kind create cluster %q failed in this Docker/cgroup environment: %v\noutput (tail):\n%s",
			clusterName, err, tailLines(out.String(), 25))
		if requireKind {
			t.Fatalf("KIND_E2E=1 set and %s", msg)
		}
		t.Skipf("skipping live kind cluster E2E (set KIND_E2E=1 to require): %s", msg)
	}
	return kcPath
}

func runKubectl(t *testing.T, kubectlBin, kubeconfig string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	fullArgs := append([]string{"--kubeconfig", kubeconfig}, args...)
	cmd := exec.CommandContext(ctx, kubectlBin, fullArgs...) //nolint:gosec // kubectl resolved via LookPath
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("kubectl %v failed: %v\n%s", args, err, out.String())
	}
	return out.String()
}

func tailLines(s string, maxLines int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) <= maxLines {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[len(lines)-maxLines:], "\n")
}

// assertVAPRejectsPodIDTamper verifies that live kube-apiserver ValidatingAdmissionPolicy
// rejects mutating karinokagi.jjgadgets.tech/pod-id on both Pod UPDATE and pods/status UPDATE,
// retrying fresh Gets on 409 Conflict when kube-scheduler or kubelet concurrently bumps
// resourceVersion during Pod startup.
func assertVAPRejectsPodIDTamper(t *testing.T, ctx context.Context, k8sClient client.Client, key client.ObjectKey) {
	t.Helper()

	const maxAttempts = 15

	retryTamper := func(opName string, updateFn func(*corev1.Pod) error) {
		t.Helper()
		var lastErr error
		for attempt := range maxAttempts {
			var fresh corev1.Pod
			if err := k8sClient.Get(ctx, key, &fresh); err != nil {
				t.Fatalf("get Pod %s before %s tamper check: %v", key, opName, err)
			}
			if fresh.Labels == nil {
				fresh.Labels = make(map[string]string)
			}
			fresh.Labels["karinokagi.jjgadgets.tech/pod-id"] = mustUUIDv4()
			err := updateFn(&fresh)
			if apierrors.IsForbidden(err) {
				return
			}
			if apierrors.IsConflict(err) {
				lastErr = err
				if attempt+1 < maxAttempts {
					time.Sleep(150 * time.Millisecond)
				}
				continue
			}
			t.Fatalf("expected VAP Forbidden when mutating pod-id on %s, got %v", opName, err)
		}
		t.Fatalf("exhausted %d attempts retrying Conflict on %s tamper check: %v", maxAttempts, opName, lastErr)
	}

	retryTamper("Pod UPDATE", func(p *corev1.Pod) error {
		return k8sClient.Update(ctx, p)
	})
	retryTamper("pods/status UPDATE", func(p *corev1.Pod) error {
		p.Status.Phase = corev1.PodRunning
		return k8sClient.Status().Update(ctx, p)
	})
}

// ensurePodRunningStatus sets Pod status.phase=Running (if not already Running) while
// retrying fresh Gets on 409 Conflict caused by concurrent kube-scheduler/kubelet updates.
func ensurePodRunningStatus(t *testing.T, ctx context.Context, k8sClient client.Client, key client.ObjectKey) corev1.Pod {
	t.Helper()

	const maxAttempts = 15
	var lastErr error
	for attempt := range maxAttempts {
		var livePod corev1.Pod
		if err := k8sClient.Get(ctx, key, &livePod); err != nil {
			t.Fatalf("get livePod %s: %v", key, err)
		}
		if livePod.Status.Phase == corev1.PodRunning {
			return livePod
		}
		livePod.Status.Phase = corev1.PodRunning
		err := k8sClient.Status().Update(ctx, &livePod)
		if err == nil {
			return livePod
		}
		if apierrors.IsConflict(err) {
			lastErr = err
			if attempt+1 < maxAttempts {
				time.Sleep(150 * time.Millisecond)
			}
			continue
		}
		t.Fatalf("set livePod %s status Running: %v", key, err)
	}
	t.Fatalf("exhausted %d attempts setting livePod %s status Running: %v", maxAttempts, key, lastErr)
	return corev1.Pod{}
}
