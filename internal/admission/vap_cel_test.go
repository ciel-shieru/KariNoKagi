package admission_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

func loadVAPManifest(t *testing.T) loadedVAP {
	t.Helper()
	manifestPath := filepath.Join("..", "..", "deploy", "base", "validatingadmissionpolicy.yaml")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read %s: %v", manifestPath, err)
	}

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
			t.Fatalf("unexpected kind %q in %s", meta.Kind, manifestPath)
		}
	}

	if out.policy == nil {
		t.Fatal("ValidatingAdmissionPolicy not found in manifest")
	}
	if out.binding == nil {
		t.Fatal("ValidatingAdmissionPolicyBinding not found in manifest")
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
