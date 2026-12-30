package admission_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	k8sadmission "k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	apiservercel "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"

	"karinokagi.jjgadgets.tech/internal/admission"
	"karinokagi.jjgadgets.tech/internal/config"
)

type loadedVAP struct {
	policy  *admissionregistrationv1.ValidatingAdmissionPolicy
	binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding
}

func renderHelmChart(t *testing.T, extraArgs ...string) []byte {
	t.Helper()
	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Fatalf("helm binary not found in PATH (run via 'mise run test' or 'mise exec -- go test'): %v", err)
	}
	chartDir := filepath.Join("..", "..", "deploy", "helm")
	args := append([]string{"template", "karinokagi", chartDir, "--namespace", "karinokagi"}, extraArgs...)
	cmd := exec.CommandContext(t.Context(), helmBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("helm %v failed (ensure 'mise run helm-lint' has built dependencies): %v\nstderr:\n%s", args, err, stderr.String())
	}
	return stdout.Bytes()
}

func loadVAPManifest(t *testing.T) loadedVAP {
	t.Helper()
	data := renderHelmChart(t, "--show-only", "templates/validatingadmissionpolicy.yaml")

	var out loadedVAP
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for {
		var raw runtime.RawExtension
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode YAML document: %v", err)
		}
		if len(bytes.TrimSpace(raw.Raw)) == 0 {
			continue
		}
		var meta metav1.TypeMeta
		if err := k8syaml.Unmarshal(raw.Raw, &meta); err != nil {
			t.Fatalf("unmarshal TypeMeta: %v", err)
		}
		switch meta.Kind {
		case "ValidatingAdmissionPolicy":
			var p admissionregistrationv1.ValidatingAdmissionPolicy
			if err := k8syaml.Unmarshal(raw.Raw, &p); err != nil {
				t.Fatalf("unmarshal ValidatingAdmissionPolicy: %v", err)
			}
			out.policy = &p
		case "ValidatingAdmissionPolicyBinding":
			var b admissionregistrationv1.ValidatingAdmissionPolicyBinding
			if err := k8syaml.Unmarshal(raw.Raw, &b); err != nil {
				t.Fatalf("unmarshal ValidatingAdmissionPolicyBinding: %v", err)
			}
			out.binding = &b
		default:
			t.Fatalf("unexpected kind %q in rendered ValidatingAdmissionPolicy template", meta.Kind)
		}
	}

	if out.policy == nil {
		t.Fatal("ValidatingAdmissionPolicy not found in rendered Helm chart")
	}
	if out.binding == nil {
		t.Fatal("ValidatingAdmissionPolicyBinding not found in rendered Helm chart")
	}
	return out
}

func compileVAPEvaluator(t *testing.T, policy *admissionregistrationv1.ValidatingAdmissionPolicy) plugincel.ConditionEvaluator {
	t.Helper()
	if len(policy.Spec.Validations) == 0 {
		t.Fatal("policy has no CEL validations")
	}

	exprs := make([]plugincel.ExpressionAccessor, 0, len(policy.Spec.Validations))
	for i, v := range policy.Spec.Validations {
		exprs = append(exprs, &matchconditions.MatchCondition{
			Name:       fmt.Sprintf("validation-%d", i),
			Expression: v.Expression,
		})
	}

	envSet := environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())
	compiler := plugincel.NewConditionCompiler(envSet)
	condEval := compiler.CompileCondition(
		exprs,
		plugincel.OptionalVariableDeclarations{
			HasParams:     false,
			HasAuthorizer: false,
		},
		environment.NewExpressions,
	)
	if errs := condEval.CompilationErrors(); len(errs) > 0 {
		t.Fatalf("CEL compilation errors: %v", errs)
	}
	return condEval
}

func evaluateVAP(
	t *testing.T,
	evaluator plugincel.ConditionEvaluator,
	op k8sadmission.Operation,
	subresource string,
	obj *corev1.Pod,
	oldObj *corev1.Pod,
	ns *corev1.Namespace,
) (bool, []string) {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 to scheme: %v", err)
	}

	gvk := schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"}
	gvr := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}

	var runtimeObj, runtimeOld runtime.Object
	if obj != nil {
		runtimeObj = obj.DeepCopy()
	}
	if oldObj != nil {
		runtimeOld = oldObj.DeepCopy()
	}

	nsName := "default"
	if ns != nil && ns.Name != "" {
		nsName = ns.Name
	}
	podName := "test-pod"
	if obj != nil && obj.Name != "" {
		podName = obj.Name
	}

	attr := k8sadmission.NewAttributesRecord(
		runtimeObj,
		runtimeOld,
		gvk,
		nsName,
		podName,
		gvr,
		subresource,
		op,
		nil,
		false,
		&user.DefaultInfo{Name: "system:admin"},
	)

	versionedAttr, err := k8sadmission.NewVersionedAttributes(attr, gvk, k8sadmission.NewObjectInterfacesFromScheme(scheme))
	if err != nil {
		t.Fatalf("NewVersionedAttributes: %v", err)
	}

	admissionReq := plugincel.CreateAdmissionRequest(
		versionedAttr,
		metav1.GroupVersionResource{Group: gvr.Group, Version: gvr.Version, Resource: gvr.Resource},
		metav1.GroupVersionKind{Group: gvk.Group, Version: gvk.Version, Kind: gvk.Kind},
	)

	results, remainingBudget, err := evaluator.ForInput(
		context.Background(),
		versionedAttr,
		admissionReq,
		plugincel.OptionalVariableBindings{},
		ns,
		apiservercel.RuntimeCELCostBudget,
	)
	if err != nil {
		t.Fatalf("CEL ForInput runtime error (must handle nil/missing cleanly): %v", err)
	}
	if remainingBudget < 0 {
		t.Fatalf("CEL cost budget exhausted: remaining=%d", remainingBudget)
	}

	allowed := true
	var failures []string
	for i, r := range results {
		if r.Error != nil {
			t.Fatalf("rule[%d] hit CEL runtime evaluation error: %v", i, r.Error)
		}
		if r.EvalResult == nil {
			t.Fatalf("rule[%d] returned nil EvalResult", i)
		}
		passed, ok := r.EvalResult.Value().(bool)
		if !ok {
			t.Fatalf("rule[%d] returned non-bool CEL result %T (%v)", i, r.EvalResult.Value(), r.EvalResult.Value())
		}
		if !passed {
			allowed = false
			failures = append(failures, fmt.Sprintf("rule[%d] denied", i))
		}
	}
	return allowed, failures
}

func podWithLabels(labels map[string]string) *corev1.Pod {
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pod",
			Namespace: "agents",
			Labels:    labels,
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "busybox"}},
		},
	}
}

func namespaceWithLabels(name string, labels map[string]string) *corev1.Namespace {
	return &corev1.Namespace{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: labels,
		},
	}
}

func TestVAPManifestStructure(t *testing.T) {
	vap := loadVAPManifest(t)

	if vap.policy.Spec.FailurePolicy == nil || *vap.policy.Spec.FailurePolicy != admissionregistrationv1.Fail {
		t.Fatalf("expected failurePolicy=Fail, got %v", vap.policy.Spec.FailurePolicy)
	}
	if vap.binding.Spec.PolicyName != vap.policy.Name {
		t.Fatalf("binding policyName %q != policy name %q", vap.binding.Spec.PolicyName, vap.policy.Name)
	}
	if !slices.Contains(vap.binding.Spec.ValidationActions, admissionregistrationv1.Deny) {
		t.Fatalf("expected Deny in validationActions, got %v", vap.binding.Spec.ValidationActions)
	}
	if vap.binding.Spec.MatchResources != nil && vap.binding.Spec.MatchResources.NamespaceSelector != nil {
		t.Fatal("VAP binding must apply cluster-wide across all namespaces")
	}

	if vap.policy.Spec.MatchConstraints == nil {
		t.Fatal("expected matchConstraints")
	}
	var coversPodsCreateUpdate, coversStatusUpdate, coversEphemeralUpdate bool
	for _, r := range vap.policy.Spec.MatchConstraints.ResourceRules {
		if slices.Contains(r.Resources, "pods") &&
			slices.Contains(r.Operations, admissionregistrationv1.Create) &&
			slices.Contains(r.Operations, admissionregistrationv1.Update) {
			coversPodsCreateUpdate = true
		}
		if slices.Contains(r.Resources, "pods/status") && slices.Contains(r.Operations, admissionregistrationv1.Update) {
			coversStatusUpdate = true
		}
		if slices.Contains(r.Resources, "pods/ephemeralcontainers") && slices.Contains(r.Operations, admissionregistrationv1.Update) {
			coversEphemeralUpdate = true
		}
	}
	if !coversPodsCreateUpdate || !coversStatusUpdate || !coversEphemeralUpdate {
		t.Fatalf("incomplete resourceRules coverage: pods=%v status=%v ephemeral=%v",
			coversPodsCreateUpdate, coversStatusUpdate, coversEphemeralUpdate)
	}
}

func TestVAPCELEvaluationCreate(t *testing.T) {
	vap := loadVAPManifest(t)
	evaluator := compileVAPEvaluator(t, vap.policy)

	enabledKey := config.LabelKey(config.DefaultDomainPrefix, config.LabelEnabledSuffix)
	enrolledKey := config.LabelKey(config.DefaultDomainPrefix, config.LabelEnrolledSuffix)
	podIDKey := config.LabelKey(config.DefaultDomainPrefix, config.LabelPodIDSuffix)

	validUUID := "550e8400-e29b-41d4-a716-446655440000"
	enabledNS := namespaceWithLabels("agents", map[string]string{enabledKey: "true"})
	disabledNS := namespaceWithLabels("other", map[string]string{enabledKey: "false"})
	unlabeledNS := namespaceWithLabels("plain", nil)

	tests := []struct {
		name      string
		pod       *corev1.Pod
		ns        *corev1.Namespace
		wantAllow bool
	}{
		{
			name: "valid enrolled pod with UUIDv4 in enabled namespace allowed",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
				podIDKey:    validUUID,
			}),
			ns:        enabledNS,
			wantAllow: true,
		},
		{
			name:      "unenrolled pod with nil labels in nil-label namespace allowed",
			pod:       podWithLabels(nil),
			ns:        unlabeledNS,
			wantAllow: true,
		},
		{
			name:      "unenrolled pod without pod-id in enabled namespace allowed",
			pod:       podWithLabels(map[string]string{"app": "web"}),
			ns:        enabledNS,
			wantAllow: true,
		},
		{
			name:      "unenrolled pod spoofing pod-id in enabled namespace denied",
			pod:       podWithLabels(map[string]string{podIDKey: validUUID}),
			ns:        enabledNS,
			wantAllow: false,
		},
		{
			name:      "unenrolled pod spoofing pod-id in plain namespace denied",
			pod:       podWithLabels(map[string]string{podIDKey: validUUID}),
			ns:        unlabeledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=false pod spoofing pod-id denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "false",
				podIDKey:    validUUID,
			}),
			ns:        enabledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=true in namespace with enabled=false denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
				podIDKey:    validUUID,
			}),
			ns:        disabledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=true in namespace with nil labels denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
				podIDKey:    validUUID,
			}),
			ns:        unlabeledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=true with missing pod-id denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
			}),
			ns:        enabledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=true with empty pod-id denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
				podIDKey:    "",
			}),
			ns:        enabledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=true with trailing newline UUIDv4 pod-id denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
				podIDKey:    "550e8400-e29b-41d4-a716-446655440000\n",
			}),
			ns:        enabledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=true with uppercase UUIDv4 pod-id denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
				podIDKey:    "550E8400-E29B-41D4-A716-446655440000",
			}),
			ns:        enabledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=true with non-UUIDv4 version nibble denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
				podIDKey:    "550e8400-e29b-11d4-a716-446655440000",
			}),
			ns:        enabledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=true with non-RFC4122 variant nibble denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
				podIDKey:    "550e8400-e29b-41d4-c716-446655440000",
			}),
			ns:        enabledNS,
			wantAllow: false,
		},
		{
			name: "enrolled=true with non-UUID arbitrary string denied",
			pod: podWithLabels(map[string]string{
				enrolledKey: "true",
				podIDKey:    "forged-pod-id",
			}),
			ns:        enabledNS,
			wantAllow: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allowed, failures := evaluateVAP(t, evaluator, k8sadmission.Create, "", tc.pod, nil, tc.ns)
			if allowed != tc.wantAllow {
				t.Fatalf("got allowed=%v, want %v (failures=%v)", allowed, tc.wantAllow, failures)
			}
		})
	}
}

func TestVAPCELEvaluationUpdate(t *testing.T) {
	vap := loadVAPManifest(t)
	evaluator := compileVAPEvaluator(t, vap.policy)

	enabledKey := config.LabelKey(config.DefaultDomainPrefix, config.LabelEnabledSuffix)
	enrolledKey := config.LabelKey(config.DefaultDomainPrefix, config.LabelEnrolledSuffix)
	podIDKey := config.LabelKey(config.DefaultDomainPrefix, config.LabelPodIDSuffix)

	uuidA := "550e8400-e29b-41d4-a716-446655440000"
	uuidB := "660e8400-e29b-41d4-b716-446655440001"
	enabledNS := namespaceWithLabels("agents", map[string]string{enabledKey: "true"})

	tests := []struct {
		name      string
		oldLabels map[string]string
		newLabels map[string]string
		wantAllow bool
	}{
		{
			name:      "nil to nil labels allowed",
			oldLabels: nil,
			newLabels: nil,
			wantAllow: true,
		},
		{
			name:      "nil to unrelated label allowed",
			oldLabels: nil,
			newLabels: map[string]string{"app": "v2"},
			wantAllow: true,
		},
		{
			name:      "unrelated label to nil allowed",
			oldLabels: map[string]string{"app": "v1"},
			newLabels: nil,
			wantAllow: true,
		},
		{
			name:      "unrelated label change keeping enrolled and pod-id identical allowed",
			oldLabels: map[string]string{enrolledKey: "true", podIDKey: uuidA, "app": "v1"},
			newLabels: map[string]string{enrolledKey: "true", podIDKey: uuidA, "app": "v2"},
			wantAllow: true,
		},
		{
			name:      "adding enrolled from nil labels denied",
			oldLabels: nil,
			newLabels: map[string]string{enrolledKey: "true"},
			wantAllow: false,
		},
		{
			name:      "adding enrolled to existing labels denied",
			oldLabels: map[string]string{"app": "v1"},
			newLabels: map[string]string{"app": "v1", enrolledKey: "true"},
			wantAllow: false,
		},
		{
			name:      "removing enrolled to nil labels denied",
			oldLabels: map[string]string{enrolledKey: "true"},
			newLabels: nil,
			wantAllow: false,
		},
		{
			name:      "removing enrolled while keeping pod-id denied",
			oldLabels: map[string]string{enrolledKey: "true", podIDKey: uuidA},
			newLabels: map[string]string{podIDKey: uuidA},
			wantAllow: false,
		},
		{
			name:      "modifying enrolled value denied",
			oldLabels: map[string]string{enrolledKey: "true", podIDKey: uuidA},
			newLabels: map[string]string{enrolledKey: "false", podIDKey: uuidA},
			wantAllow: false,
		},
		{
			name:      "adding pod-id from nil labels denied",
			oldLabels: nil,
			newLabels: map[string]string{podIDKey: uuidA},
			wantAllow: false,
		},
		{
			name:      "removing pod-id to nil labels denied",
			oldLabels: map[string]string{podIDKey: uuidA},
			newLabels: nil,
			wantAllow: false,
		},
		{
			name:      "removing pod-id while keeping enrolled denied",
			oldLabels: map[string]string{enrolledKey: "true", podIDKey: uuidA},
			newLabels: map[string]string{enrolledKey: "true"},
			wantAllow: false,
		},
		{
			name:      "modifying pod-id denied",
			oldLabels: map[string]string{enrolledKey: "true", podIDKey: uuidA},
			newLabels: map[string]string{enrolledKey: "true", podIDKey: uuidB},
			wantAllow: false,
		},
	}

	subresources := []string{"", "status", "ephemeralcontainers"}
	for _, sub := range subresources {
		subLabel := sub
		if subLabel == "" {
			subLabel = "pods"
		}
		t.Run(subLabel, func(t *testing.T) {
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					oldPod := podWithLabels(tc.oldLabels)
					newPod := podWithLabels(tc.newLabels)
					newPod.Annotations = map[string]string{"updated": "yes"}
					allowed, failures := evaluateVAP(t, evaluator, k8sadmission.Update, sub, newPod, oldPod, enabledNS)
					if allowed != tc.wantAllow {
						t.Fatalf("subresource=%q: got allowed=%v, want %v (failures=%v)", subLabel, allowed, tc.wantAllow, failures)
					}
				})
			}
		})
	}
}

func TestMutatorOutputSatisfiesVAP(t *testing.T) {
	vap := loadVAPManifest(t)
	evaluator := compileVAPEvaluator(t, vap.policy)

	cfg := testConfig()
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	enabledKey := cfg.LabelKey(config.LabelEnabledSuffix)
	podIDKey := cfg.LabelKey(config.LabelPodIDSuffix)

	pod := baseEnrolledPod()
	pod.Labels[podIDKey] = "not-a-valid-uuid"

	req := makeCreatePodRequest(t, pod)
	resp := mutator.Handle(context.Background(), req)
	patched := applyResponseToPod(t, req.Object.Raw, resp)

	enabledNS := namespaceWithLabels("agents", map[string]string{enabledKey: "true"})
	if allowed, failures := evaluateVAP(t, evaluator, k8sadmission.Create, "", patched, nil, enabledNS); !allowed {
		t.Fatalf("mutated pod failed VAP in enabled namespace: %v", failures)
	}

	disabledNS := namespaceWithLabels("untrusted", nil)
	if allowed, _ := evaluateVAP(t, evaluator, k8sadmission.Create, "", patched, nil, disabledNS); allowed {
		t.Fatal("mutated enrolled pod must still be denied by VAP in non-enabled namespace")
	}
}

func TestHelmChartRenderingAndSecurityInvariants(t *testing.T) {
	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Fatalf("helm binary not found in PATH: %v", err)
	}
	chartDir := filepath.Join("..", "..", "deploy", "helm")

	// 1. Strict helm lint must pass.
	lintCmd := exec.CommandContext(t.Context(), helmBin, "lint", "--strict", chartDir)
	if out, err := lintCmd.CombinedOutput(); err != nil {
		t.Fatalf("helm lint --strict failed: %v\n%s", err, string(out))
	}

	// 2. Composed JSON Schema must reject BOTH invalid karinokagi.* AND invalid common.* values.
	invalidCases := []struct {
		name    string
		setFlag string
	}{
		{name: "invalid networkPolicyKind", setFlag: "karinokagi.networkPolicyKind=invalid"},
		{name: "fail-open webhook failurePolicy", setFlag: "karinokagi.webhook.failurePolicy=Ignore"},
		{name: "fail-open VAP failurePolicy", setFlag: "karinokagi.validatingAdmissionPolicy.failurePolicy=Ignore"},
		{name: "forbidden llm errorFallback=allow", setFlag: "karinokagi.llm.errorFallback=allow"},
		{name: "invalid bjw-s common defaultPodOptionsStrategy", setFlag: "defaultPodOptionsStrategy=invalid"},
	}
	for _, tc := range invalidCases {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), helmBin, "template", "karinokagi", chartDir, "--namespace", "karinokagi", "--set", tc.setFlag)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected helm template with --set %s to fail schema validation, but succeeded:\n%s", tc.setFlag, string(out))
			}
		})
	}

	// 3. Render full chart with existingSecret + authorizedSubjects and verify every rendered object.
	rendered := renderHelmChart(t,
		"--set", "karinokagi.existingSecret=knk-secrets",
		"--set", "karinokagi.authorizedSubjects={agents:openclaw}",
	)

	var (
		deployment  *appsv1.Deployment
		mainSvc     *corev1.Service
		peerSvc     *corev1.Service
		pdb         *policyv1.PodDisruptionBudget
		sa          *corev1.ServiceAccount
		clusterRole *rbacv1.ClusterRole
		crb         *rbacv1.ClusterRoleBinding
		role        *rbacv1.Role
		rb          *rbacv1.RoleBinding
		webhook     *admissionregistrationv1.MutatingWebhookConfiguration
		vap         *admissionregistrationv1.ValidatingAdmissionPolicy
		vapBinding  *admissionregistrationv1.ValidatingAdmissionPolicyBinding
		issuers     []*unstructured.Unstructured
		certs       []*unstructured.Unstructured
	)

	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
	for {
		var raw runtime.RawExtension
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode rendered Helm YAML: %v", err)
		}
		if len(bytes.TrimSpace(raw.Raw)) == 0 {
			continue
		}
		var meta metav1.TypeMeta
		if err := k8syaml.Unmarshal(raw.Raw, &meta); err != nil {
			t.Fatalf("unmarshal TypeMeta: %v", err)
		}
		switch meta.Kind {
		case "Deployment":
			var obj appsv1.Deployment
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal Deployment: %v", err)
			}
			deployment = &obj
		case "Service":
			var obj corev1.Service
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal Service: %v", err)
			}
			if obj.Spec.ClusterIP == corev1.ClusterIPNone {
				peerSvc = &obj
			} else {
				mainSvc = &obj
			}
		case "PodDisruptionBudget":
			var obj policyv1.PodDisruptionBudget
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal PDB: %v", err)
			}
			pdb = &obj
		case "ServiceAccount":
			var obj corev1.ServiceAccount
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal ServiceAccount: %v", err)
			}
			sa = &obj
		case "ClusterRole":
			var obj rbacv1.ClusterRole
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal ClusterRole: %v", err)
			}
			clusterRole = &obj
		case "ClusterRoleBinding":
			var obj rbacv1.ClusterRoleBinding
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal ClusterRoleBinding: %v", err)
			}
			crb = &obj
		case "Role":
			var obj rbacv1.Role
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal Role: %v", err)
			}
			role = &obj
		case "RoleBinding":
			var obj rbacv1.RoleBinding
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal RoleBinding: %v", err)
			}
			rb = &obj
		case "MutatingWebhookConfiguration":
			var obj admissionregistrationv1.MutatingWebhookConfiguration
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal MutatingWebhookConfiguration: %v", err)
			}
			webhook = &obj
		case "ValidatingAdmissionPolicy":
			var obj admissionregistrationv1.ValidatingAdmissionPolicy
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal ValidatingAdmissionPolicy: %v", err)
			}
			vap = &obj
		case "ValidatingAdmissionPolicyBinding":
			var obj admissionregistrationv1.ValidatingAdmissionPolicyBinding
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal ValidatingAdmissionPolicyBinding: %v", err)
			}
			vapBinding = &obj
		case "Issuer":
			var obj unstructured.Unstructured
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal Issuer: %v", err)
			}
			issuers = append(issuers, &obj)
		case "Certificate":
			var obj unstructured.Unstructured
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal Certificate: %v", err)
			}
			certs = append(certs, &obj)
		}
	}

	if deployment == nil || mainSvc == nil || peerSvc == nil || pdb == nil || sa == nil ||
		clusterRole == nil || crb == nil || role == nil || rb == nil || webhook == nil ||
		vap == nil || vapBinding == nil {
		t.Fatalf("missing required Kubernetes objects: deploy=%v mainSvc=%v peerSvc=%v pdb=%v sa=%v cr=%v crb=%v role=%v rb=%v webhook=%v vap=%v vapBinding=%v",
			deployment != nil, mainSvc != nil, peerSvc != nil, pdb != nil, sa != nil,
			clusterRole != nil, crb != nil, role != nil, rb != nil, webhook != nil,
			vap != nil, vapBinding != nil)
	}

	// HA & Pod security invariants on Deployment.
	if deployment.Spec.Replicas == nil || *deployment.Spec.Replicas != 2 {
		t.Errorf("Deployment replicas = %v, want 2", deployment.Spec.Replicas)
	}
	if deployment.Spec.Strategy.Type != appsv1.RollingUpdateDeploymentStrategyType ||
		deployment.Spec.Strategy.RollingUpdate == nil ||
		deployment.Spec.Strategy.RollingUpdate.MaxUnavailable.IntVal != 0 {
		t.Errorf("Deployment strategy must be RollingUpdate with maxUnavailable=0, got %+v", deployment.Spec.Strategy)
	}
	podSpec := deployment.Spec.Template.Spec
	if podSpec.OS == nil || podSpec.OS.Name != corev1.Linux {
		t.Errorf("Pod OS = %+v, want linux", podSpec.OS)
	}
	if podSpec.SecurityContext == nil ||
		podSpec.SecurityContext.RunAsNonRoot == nil || !*podSpec.SecurityContext.RunAsNonRoot ||
		podSpec.SecurityContext.RunAsUser == nil || *podSpec.SecurityContext.RunAsUser != 65532 ||
		podSpec.SecurityContext.RunAsGroup == nil || *podSpec.SecurityContext.RunAsGroup != 65532 ||
		podSpec.SecurityContext.SeccompProfile == nil || podSpec.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Errorf("Pod securityContext must enforce rootless 65532:65532 RuntimeDefault, got %+v", podSpec.SecurityContext)
	}
	if podSpec.Affinity == nil || podSpec.Affinity.PodAntiAffinity == nil {
		t.Error("Deployment missing podAntiAffinity")
	}
	if len(podSpec.Containers) != 1 {
		t.Fatalf("expected 1 container, got %d", len(podSpec.Containers))
	}
	c := podSpec.Containers[0]
	if c.SecurityContext == nil ||
		c.SecurityContext.ReadOnlyRootFilesystem == nil || !*c.SecurityContext.ReadOnlyRootFilesystem ||
		c.SecurityContext.AllowPrivilegeEscalation == nil || *c.SecurityContext.AllowPrivilegeEscalation ||
		c.SecurityContext.Capabilities == nil || !slices.Contains(c.SecurityContext.Capabilities.Drop, "ALL") {
		t.Errorf("Container securityContext missing restricted controls: %+v", c.SecurityContext)
	}
	foundExistingSecret := false
	for _, ef := range c.EnvFrom {
		if ef.SecretRef != nil && ef.SecretRef.Name == "knk-secrets" {
			foundExistingSecret = true
		}
	}
	if !foundExistingSecret {
		t.Errorf("expected container envFrom to include existingSecret 'knk-secrets', got %+v", c.EnvFrom)
	}
	foundPodNS := false
	foundAuthSubjects := false
	for _, e := range c.Env {
		if e.Name == "POD_NAMESPACE" && e.ValueFrom != nil && e.ValueFrom.FieldRef != nil && e.ValueFrom.FieldRef.FieldPath == "metadata.namespace" {
			foundPodNS = true
		}
		if e.Name == "AUTHORIZED_SUBJECTS" && e.Value == "agents:openclaw" {
			foundAuthSubjects = true
		}
	}
	if !foundPodNS || !foundAuthSubjects {
		t.Errorf("expected POD_NAMESPACE downward API (%v) and AUTHORIZED_SUBJECTS (%v)", foundPodNS, foundAuthSubjects)
	}
	foundPeerToken := false
	for _, v := range podSpec.Volumes {
		if v.Name == "peer-token" && v.Projected != nil {
			for _, src := range v.Projected.Sources {
				if src.ServiceAccountToken != nil && src.ServiceAccountToken.Audience == "karinokagi.jjgadgets.tech" {
					foundPeerToken = true
				}
			}
		}
	}
	if !foundPeerToken {
		t.Error("expected projected peer-token volume with audience karinokagi.jjgadgets.tech")
	}

	// Service port invariants (main ClusterIP :8080 & :443->webhook, peer headless :8444).
	if mainSvc.Spec.Type != corev1.ServiceTypeClusterIP || mainSvc.Spec.ClusterIP == corev1.ClusterIPNone {
		t.Errorf("mainSvc must be ClusterIP, got type=%s clusterIP=%s", mainSvc.Spec.Type, mainSvc.Spec.ClusterIP)
	}
	var hasHTTP8080, hasWebhook443 bool
	for _, p := range mainSvc.Spec.Ports {
		if p.Port == 8080 && p.TargetPort.StrVal == "http" {
			hasHTTP8080 = true
		}
		if p.Port == 443 && p.TargetPort.StrVal == "webhook" {
			hasWebhook443 = true
		}
	}
	if !hasHTTP8080 || !hasWebhook443 {
		t.Errorf("mainSvc missing expected ports 8080->http (%v) or 443->webhook (%v): %+v", hasHTTP8080, hasWebhook443, mainSvc.Spec.Ports)
	}
	if peerSvc.Spec.ClusterIP != corev1.ClusterIPNone {
		t.Errorf("peerSvc must be headless (ClusterIP: None), got %q", peerSvc.Spec.ClusterIP)
	}
	var hasPeer8444 bool
	for _, p := range peerSvc.Spec.Ports {
		if p.Port == 8444 && p.TargetPort.StrVal == "peer" {
			hasPeer8444 = true
		}
	}
	if !hasPeer8444 {
		t.Errorf("peerSvc missing expected port 8444->peer: %+v", peerSvc.Spec.Ports)
	}

	// PDB invariant.
	if pdb.Spec.MinAvailable == nil || pdb.Spec.MinAvailable.IntVal != 1 {
		t.Errorf("PDB minAvailable = %v, want 1", pdb.Spec.MinAvailable)
	}

	// Least-privilege RBAC: zero aggregate-to-view/edit and zero cluster-wide secrets.
	for k := range clusterRole.Labels {
		if strings.Contains(k, "aggregate-to-view") || strings.Contains(k, "aggregate-to-edit") {
			t.Errorf("ClusterRole must not carry aggregation label %q", k)
		}
	}
	for _, r := range clusterRole.Rules {
		if slices.Contains(r.Resources, "secrets") {
			t.Errorf("ClusterRole must not grant cluster-wide secrets access: %+v", r)
		}
	}

	// Two isolated 2-tier ML-DSA-87 cert-manager PKIs (ADR 0013): a webhook
	// chain and a peer chain, each selfsigned-bootstrap -> root CA (Certificate)
	// -> CA Issuer -> serving Certificate, DNS SANs only (zero IP SANs).
	if len(issuers) != 3 || len(certs) != 4 {
		t.Fatalf("expected 3 cert-manager Issuers and 4 Certificates (split webhook+peer PKI), got %d issuers and %d certs", len(issuers), len(certs))
	}
	issuerNames := make(map[string]bool, len(issuers))
	for _, issuer := range issuers {
		issuerNames[issuer.GetName()] = true
	}
	for _, want := range []string{"karinokagi-selfsigned", "karinokagi-webhook-ca-issuer", "karinokagi-peer-ca-issuer"} {
		if !issuerNames[want] {
			t.Errorf("expected Issuer %s in rendered chart", want)
		}
	}
	foundWebhookLeaf, foundPeerLeaf := false, false
	for _, cert := range certs {
		isCA, _, _ := unstructured.NestedBool(cert.Object, "spec", "isCA")
		alg, _, _ := unstructured.NestedString(cert.Object, "spec", "privateKey", "algorithm")
		size, _, _ := unstructured.NestedInt64(cert.Object, "spec", "privateKey", "size")
		if alg != "MLDSA" || size != 87 {
			t.Errorf("Certificate %s must use ML-DSA-87, got %s/%d", cert.GetName(), alg, size)
		}
		// ADR 0013: MLDSA Certificates omit signatureAlgorithm/encoding, rotate
		// Always, and no Certificate may request key encipherment (signature-only).
		if _, found, _ := unstructured.NestedString(cert.Object, "spec", "privateKey", "signatureAlgorithm"); found {
			t.Errorf("Certificate %s must omit signatureAlgorithm for MLDSA", cert.GetName())
		}
		if _, found, _ := unstructured.NestedString(cert.Object, "spec", "privateKey", "encoding"); found {
			t.Errorf("Certificate %s must omit encoding for MLDSA", cert.GetName())
		}
		if rotation, _, _ := unstructured.NestedString(cert.Object, "spec", "privateKey", "rotationPolicy"); rotation != "Always" {
			t.Errorf("Certificate %s rotationPolicy = %q, want Always", cert.GetName(), rotation)
		}
		if usages, _, _ := unstructured.NestedStringSlice(cert.Object, "spec", "usages"); slices.Contains(usages, "key encipherment") {
			t.Errorf("Certificate %s must not request key encipherment: %v", cert.GetName(), usages)
		}
		if ips, found, _ := unstructured.NestedStringSlice(cert.Object, "spec", "ipAddresses"); found && len(ips) > 0 {
			t.Errorf("Certificate %s must have zero IP SANs, got %v", cert.GetName(), ips)
		}
		if !isCA {
			dnsNames, _, _ := unstructured.NestedStringSlice(cert.Object, "spec", "dnsNames")
			switch cert.GetName() {
			case "karinokagi-webhook-serving-cert":
				foundWebhookLeaf = true
				if !slices.Contains(dnsNames, "karinokagi.karinokagi.svc") {
					t.Errorf("webhook leaf missing webhook Service DNS SAN: %v", dnsNames)
				}
			case "karinokagi-peer-serving-cert":
				foundPeerLeaf = true
				for _, want := range []string{"karinokagi-peer.karinokagi.svc", "*.karinokagi-peer.karinokagi.svc"} {
					if !slices.Contains(dnsNames, want) {
						t.Errorf("peer leaf missing expected DNS SAN %q: %v", want, dnsNames)
					}
				}
			default:
				t.Errorf("unexpected non-CA Certificate %s in rendered chart", cert.GetName())
			}
		}
	}
	if !foundWebhookLeaf || !foundPeerLeaf {
		t.Errorf("expected both webhook and peer serving leaf Certificates, found webhook=%v peer=%v", foundWebhookLeaf, foundPeerLeaf)
	}

	// MutatingWebhookConfiguration fail-closed invariants.
	// ADR 0013: inject-ca-from points strictly at the isolated webhook root CA.
	if webhook.Annotations["cert-manager.io/inject-ca-from"] != "karinokagi/karinokagi-webhook-root-ca" {
		t.Errorf("unexpected webhook inject-ca-from annotation: %v", webhook.Annotations)
	}
	if len(webhook.Webhooks) != 1 {
		t.Fatalf("expected 1 webhook entry, got %d", len(webhook.Webhooks))
	}
	wh := webhook.Webhooks[0]
	if wh.FailurePolicy == nil || *wh.FailurePolicy != admissionregistrationv1.Fail {
		t.Errorf("webhook failurePolicy = %v, want Fail", wh.FailurePolicy)
	}
	if wh.ReinvocationPolicy == nil || *wh.ReinvocationPolicy != admissionregistrationv1.NeverReinvocationPolicy {
		t.Errorf("webhook reinvocationPolicy = %v, want Never", wh.ReinvocationPolicy)
	}
	if wh.SideEffects == nil || *wh.SideEffects != admissionregistrationv1.SideEffectClassNone {
		t.Errorf("webhook sideEffects = %v, want None", wh.SideEffects)
	}
	if wh.ClientConfig.Service == nil || wh.ClientConfig.Service.Name != "karinokagi" || wh.ClientConfig.Service.Path == nil || *wh.ClientConfig.Service.Path != "/mutate-pod" {
		t.Errorf("unexpected webhook clientConfig.service: %+v", wh.ClientConfig.Service)
	}

	// 4. Regression test: large YAML integer & string Telegram user IDs must never render in scientific notation.
	t.Run("telegram_large_user_ids_decimal_from_yaml", func(t *testing.T) {
		valuesFile := filepath.Join(t.TempDir(), "values-telegram.yaml")
		yamlValues := "karinokagi:\n  notifiers:\n    telegram:\n      allowedUserIDs:\n        - 123456789\n        - 7654321098\n        - \"9007199254740993\"\n"
		if err := os.WriteFile(valuesFile, []byte(yamlValues), 0o600); err != nil {
			t.Fatalf("write values file: %v", err)
		}
		out := renderHelmChart(t, "-f", valuesFile, "--show-only", "templates/common.yaml")
		dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(out), 4096)
		var gotTG string
		for {
			var raw runtime.RawExtension
			if err := dec.Decode(&raw); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("decode YAML: %v", err)
			}
			var meta metav1.TypeMeta
			if err := k8syaml.Unmarshal(raw.Raw, &meta); err != nil || meta.Kind != "Deployment" {
				continue
			}
			var dep appsv1.Deployment
			if err := k8syaml.Unmarshal(raw.Raw, &dep); err != nil {
				t.Fatalf("unmarshal Deployment: %v", err)
			}
			for _, env := range dep.Spec.Template.Spec.Containers[0].Env {
				if env.Name == "TELEGRAM_ALLOWED_USER_IDS" {
					gotTG = env.Value
				}
			}
		}
		wantTG := "123456789,7654321098,9007199254740993"
		if gotTG != wantTG {
			t.Fatalf("TELEGRAM_ALLOWED_USER_IDS = %q, want %q", gotTG, wantTG)
		}
	})

	// 5. Regression test: serviceAccount.karinokagi.forceRename must keep Deployment SA and RBAC subjects in sync.
	t.Run("serviceaccount_forceRename_matches_rbac_subjects", func(t *testing.T) {
		out := renderHelmChart(t, "--set", "serviceAccount.karinokagi.forceRename=custom-sa")
		dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(out), 4096)
		var depSA, saName, crbSA, rbSA string
		for {
			var raw runtime.RawExtension
			if err := dec.Decode(&raw); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("decode YAML: %v", err)
			}
			if len(bytes.TrimSpace(raw.Raw)) == 0 {
				continue
			}
			var meta metav1.TypeMeta
			if err := k8syaml.Unmarshal(raw.Raw, &meta); err != nil {
				t.Fatalf("unmarshal TypeMeta: %v", err)
			}
			switch meta.Kind {
			case "ServiceAccount":
				var obj corev1.ServiceAccount
				if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
					t.Fatalf("unmarshal ServiceAccount: %v", err)
				}
				saName = obj.Name
			case "Deployment":
				var obj appsv1.Deployment
				if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
					t.Fatalf("unmarshal Deployment: %v", err)
				}
				depSA = obj.Spec.Template.Spec.ServiceAccountName
			case "ClusterRoleBinding":
				var obj rbacv1.ClusterRoleBinding
				if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
					t.Fatalf("unmarshal ClusterRoleBinding: %v", err)
				}
				if len(obj.Subjects) > 0 {
					crbSA = obj.Subjects[0].Name
				}
			case "RoleBinding":
				var obj rbacv1.RoleBinding
				if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
					t.Fatalf("unmarshal RoleBinding: %v", err)
				}
				if len(obj.Subjects) > 0 {
					rbSA = obj.Subjects[0].Name
				}
			}
		}
		if saName != "custom-sa" || depSA != "custom-sa" || crbSA != "custom-sa" || rbSA != "custom-sa" {
			t.Fatalf("SA mismatch under forceRename=custom-sa: ServiceAccount=%q Deployment=%q ClusterRoleBinding=%q RoleBinding=%q",
				saName, depSA, crbSA, rbSA)
		}
	})
}

// TestHelmChartWebhookLegacyECDSAOverride proves the ADR 0013 K8s<=1.37 legacy
// override: --set karinokagi.tls.webhook.algorithm=ECDSA --set
// karinokagi.tls.webhook.size=521 flips ONLY the webhook chain (root CA +
// serving cert) to ECDSA P-521 with rotationPolicy Always, while the peer chain
// stays ML-DSA-87 (peer verification is KariNoKagi code, not kube-apiserver, so
// it needs no legacy fallback). The webhook inject-ca-from annotation must keep
// pointing at the isolated webhook root CA, and no Certificate may request key
// encipherment (signature-only, RFC 5480 / ADR 0010).
func TestHelmChartWebhookLegacyECDSAOverride(t *testing.T) {
	rendered := renderHelmChart(t,
		"--set", "karinokagi.tls.webhook.algorithm=ECDSA",
		"--set", "karinokagi.tls.webhook.size=521",
	)

	certsByName := map[string]*unstructured.Unstructured{}
	var webhook *admissionregistrationv1.MutatingWebhookConfiguration

	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(rendered), 4096)
	for {
		var raw runtime.RawExtension
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode rendered Helm YAML: %v", err)
		}
		if len(bytes.TrimSpace(raw.Raw)) == 0 {
			continue
		}
		var meta metav1.TypeMeta
		if err := k8syaml.Unmarshal(raw.Raw, &meta); err != nil {
			t.Fatalf("unmarshal TypeMeta: %v", err)
		}
		switch meta.Kind {
		case "Certificate":
			var obj unstructured.Unstructured
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal Certificate: %v", err)
			}
			certsByName[obj.GetName()] = &obj
		case "MutatingWebhookConfiguration":
			var obj admissionregistrationv1.MutatingWebhookConfiguration
			if err := k8syaml.Unmarshal(raw.Raw, &obj); err != nil {
				t.Fatalf("unmarshal MutatingWebhookConfiguration: %v", err)
			}
			webhook = &obj
		}
	}

	// Helper to assert a Certificate's privateKey algorithm/size/rotation.
	assertCert := func(name, wantAlg string, wantSize int64) {
		t.Helper()
		cert, ok := certsByName[name]
		if !ok {
			t.Fatalf("expected Certificate %s in rendered chart", name)
		}
		alg, _, _ := unstructured.NestedString(cert.Object, "spec", "privateKey", "algorithm")
		size, _, _ := unstructured.NestedInt64(cert.Object, "spec", "privateKey", "size")
		rotation, _, _ := unstructured.NestedString(cert.Object, "spec", "privateKey", "rotationPolicy")
		if alg != wantAlg || size != wantSize {
			t.Errorf("Certificate %s privateKey = %s/%d, want %s/%d", name, alg, size, wantAlg, wantSize)
		}
		if rotation != "Always" {
			t.Errorf("Certificate %s rotationPolicy = %q, want Always", name, rotation)
		}
		if usages, _, _ := unstructured.NestedStringSlice(cert.Object, "spec", "usages"); slices.Contains(usages, "key encipherment") {
			t.Errorf("Certificate %s must not request key encipherment: %v", name, usages)
		}
		if ips, found, _ := unstructured.NestedStringSlice(cert.Object, "spec", "ipAddresses"); found && len(ips) > 0 {
			t.Errorf("Certificate %s must have zero IP SANs, got %v", name, ips)
		}
	}

	// Webhook chain flips to ECDSA P-521; peer chain stays ML-DSA-87.
	assertCert("karinokagi-webhook-root-ca", "ECDSA", 521)
	assertCert("karinokagi-webhook-serving-cert", "ECDSA", 521)
	assertCert("karinokagi-peer-root-ca", "MLDSA", 87)
	assertCert("karinokagi-peer-serving-cert", "MLDSA", 87)

	// The override must NOT flip the peer chain to ECDSA nor the webhook to MLDSA.
	if peerRoot, ok := certsByName["karinokagi-peer-root-ca"]; ok {
		if alg, _, _ := unstructured.NestedString(peerRoot.Object, "spec", "privateKey", "algorithm"); alg == "ECDSA" {
			t.Error("peer root CA must NOT flip to ECDSA under the webhook-only override")
		}
	}

	// inject-ca-from must keep pointing strictly at the isolated webhook root CA.
	if webhook == nil {
		t.Fatal("MutatingWebhookConfiguration not found in rendered chart")
	}
	if got := webhook.Annotations["cert-manager.io/inject-ca-from"]; got != "karinokagi/karinokagi-webhook-root-ca" {
		t.Errorf("inject-ca-from = %q, want %q", got, "karinokagi/karinokagi-webhook-root-ca")
	}
}
