package v1alpha1

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
)

func TestSchemeRegistration(t *testing.T) {
	t.Parallel()

	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatalf("AddToScheme() error: %v", err)
	}

	gvk := GroupVersion.WithKind("NetworkAccessRequest")
	obj, err := s.New(gvk)
	if err != nil {
		t.Fatalf("scheme.New(%v) error: %v", gvk, err)
	}
	if _, ok := obj.(*NetworkAccessRequest); !ok {
		t.Fatalf("scheme.New(%v) returned %T, want *NetworkAccessRequest", gvk, obj)
	}

	listGVK := GroupVersion.WithKind("NetworkAccessRequestList")
	listObj, err := s.New(listGVK)
	if err != nil {
		t.Fatalf("scheme.New(%v) error: %v", listGVK, err)
	}
	if _, ok := listObj.(*NetworkAccessRequestList); !ok {
		t.Fatalf("scheme.New(%v) returned %T, want *NetworkAccessRequestList", listGVK, listObj)
	}
}

func TestNoUserPromptFieldInGoTypes(t *testing.T) {
	t.Parallel()

	visited := map[reflect.Type]bool{}
	var checkType func(rt reflect.Type, path string)
	checkType = func(rt reflect.Type, path string) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Array || rt.Kind() == reflect.Map {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct || visited[rt] {
			return
		}
		visited[rt] = true

		for i := range rt.NumField() {
			f := rt.Field(i)
			lowerName := strings.ToLower(f.Name)
			lowerTag := strings.ToLower(f.Tag.Get("json"))
			if strings.Contains(lowerName, "prompt") || strings.Contains(lowerTag, "prompt") {
				t.Errorf("privacy violation: forbidden prompt field %s.%s (json:%q)", path, f.Name, f.Tag.Get("json"))
			}
			checkType(f.Type, path+"."+f.Name)
		}
	}

	checkType(reflect.TypeFor[NetworkAccessRequest](), "NetworkAccessRequest")
	checkType(reflect.TypeFor[NetworkAccessRequestList](), "NetworkAccessRequestList")
}

func TestDeepCopyIndependence(t *testing.T) {
	t.Parallel()

	now := metav1.NewTime(time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC))
	later := metav1.NewTime(now.Add(15 * time.Minute))
	dur := metav1.Duration{Duration: 15 * time.Minute}

	orig := &NetworkAccessRequest{
		TypeMeta: metav1.TypeMeta{
			APIVersion: GroupVersion.String(),
			Kind:       "NetworkAccessRequest",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nar-test-1",
			Namespace: "openclaw",
			Labels:    map[string]string{"app.kubernetes.io/managed-by": "karinokagi"},
		},
		Spec: NetworkAccessRequestSpec{
			SourcePod: SourcePodRef{
				Name:           "agent-0",
				UID:            types.UID("11111111-2222-3333-4444-555555555555"),
				PodID:          "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
				ServiceAccount: "openclaw",
				SessionID:      "sess-1",
			},
			PolicyKind:        PolicyKindCilium,
			ValidityMode:      ValidityModeTurn,
			RequestedDuration: &dur,
			Justification:     "Fetch papers from arxiv.org",
			DestinationType:   DestinationTypeFQDN,
			Destination: DestinationSpec{
				FQDN: &FQDNDestination{Hostnames: []string{"arxiv.org", "*.arxiv.org"}},
				CIDR: &CIDRDestination{Prefixes: []string{"100.64.0.1/32"}},
				Pod: &PodDestination{
					Targets: []PodTarget{
						{
							PodSelector: metav1.LabelSelector{
								MatchLabels: map[string]string{"app": "search"},
								MatchExpressions: []metav1.LabelSelectorRequirement{
									{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"backend"}},
								},
							},
							NamespaceSelector: metav1.LabelSelector{
								MatchLabels: map[string]string{"kubernetes.io/metadata.name": "tools"},
							},
						},
					},
				},
			},
			Ports: []PortSpec{{Port: 443, Protocol: ProtocolTCP}},
		},
		Status: NetworkAccessRequestStatus{
			Phase:               PhaseApproved,
			Reviewer:            "llm",
			DecisionReason:      "Matches verified user request",
			LLMEscalationReason: "escalated once",
			TerminationReason:   TerminationReasonTTLExpired,
			ChildPolicyRef: &ChildPolicyRef{
				APIVersion: "cilium.io/v2",
				Kind:       "CiliumNetworkPolicy",
				Name:       "knk-nar-test-1",
				Namespace:  "openclaw",
			},
			PolicyApplied:     true,
			NotifiedAt:        &now,
			GrantedAt:         &now,
			ExpiresAt:         &later,
			TerminatedAt:      &later,
			CallbackTokenHash: strings.Repeat("a", 64),
			Conditions: []metav1.Condition{
				{
					Type:               "PolicyApplied",
					Status:             metav1.ConditionTrue,
					Reason:             "Reconciled",
					Message:            "Policy created",
					LastTransitionTime: now,
				},
			},
		},
	}

	cp := orig.DeepCopy()
	if !reflect.DeepEqual(orig, cp) {
		t.Fatalf("DeepCopy mismatch:\ngot:  %#v\nwant: %#v", cp, orig)
	}

	// Mutate every mutable reference on copy and assert original is unchanged.
	cp.Labels["app.kubernetes.io/managed-by"] = "mutated"
	cp.Spec.RequestedDuration.Duration = 99 * time.Hour
	cp.Spec.Destination.FQDN.Hostnames[0] = "evil.example"
	cp.Spec.Destination.CIDR.Prefixes[0] = "198.51.100.1/32"
	cp.Spec.Destination.Pod.Targets[0].PodSelector.MatchLabels["app"] = "mutated"
	cp.Spec.Destination.Pod.Targets[0].PodSelector.MatchExpressions[0].Values[0] = "mutated"
	cp.Spec.Destination.Pod.Targets[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] = "mutated"
	cp.Spec.Ports[0].Port = 80
	cp.Status.ChildPolicyRef.Name = "mutated"
	cp.Status.NotifiedAt.Time = time.Time{}
	cp.Status.GrantedAt.Time = time.Time{}
	cp.Status.ExpiresAt.Time = time.Time{}
	cp.Status.TerminatedAt.Time = time.Time{}
	cp.Status.Conditions[0].Reason = "Mutated"

	if orig.Labels["app.kubernetes.io/managed-by"] != "karinokagi" {
		t.Error("ObjectMeta.Labels aliased")
	}
	if orig.Spec.RequestedDuration.Duration != 15*time.Minute {
		t.Error("Spec.RequestedDuration aliased")
	}
	if orig.Spec.Destination.FQDN.Hostnames[0] != "arxiv.org" {
		t.Error("Spec.Destination.FQDN.Hostnames aliased")
	}
	if orig.Spec.Destination.CIDR.Prefixes[0] != "100.64.0.1/32" {
		t.Error("Spec.Destination.CIDR.Prefixes aliased")
	}
	if orig.Spec.Destination.Pod.Targets[0].PodSelector.MatchLabels["app"] != "search" {
		t.Error("Spec.Destination.Pod.Targets.PodSelector aliased")
	}
	if orig.Spec.Destination.Pod.Targets[0].PodSelector.MatchExpressions[0].Values[0] != "backend" {
		t.Error("Spec.Destination.Pod.Targets.PodSelector.MatchExpressions aliased")
	}
	if orig.Spec.Destination.Pod.Targets[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "tools" {
		t.Error("Spec.Destination.Pod.Targets.NamespaceSelector aliased")
	}
	if orig.Spec.Ports[0].Port != 443 {
		t.Error("Spec.Ports aliased")
	}
	if orig.Status.ChildPolicyRef.Name != "knk-nar-test-1" {
		t.Error("Status.ChildPolicyRef aliased")
	}
	if !orig.Status.GrantedAt.Equal(&now) || !orig.Status.ExpiresAt.Equal(&later) {
		t.Error("Status timestamps aliased")
	}
	if orig.Status.Conditions[0].Reason != "Reconciled" {
		t.Error("Status.Conditions aliased")
	}

	// List DeepCopy and nil safety.
	list := &NetworkAccessRequestList{Items: []NetworkAccessRequest{*orig}}
	listCopy := list.DeepCopy()
	listCopy.Items[0].Name = "changed"
	if list.Items[0].Name != "nar-test-1" {
		t.Error("NetworkAccessRequestList.Items aliased")
	}
	var nilNAR *NetworkAccessRequest
	if nilNAR.DeepCopy() != nil || nilNAR.DeepCopyObject() != nil {
		t.Error("nil NetworkAccessRequest DeepCopy should return nil")
	}
	var nilList *NetworkAccessRequestList
	if nilList.DeepCopy() != nil || nilList.DeepCopyObject() != nil {
		t.Error("nil NetworkAccessRequestList DeepCopy should return nil")
	}
}

func TestDestinationSpecTypeHelper(t *testing.T) {
	t.Parallel()

	if got := (DestinationSpec{FQDN: &FQDNDestination{Hostnames: []string{"example.com"}}}).Type(); got != DestinationTypeFQDN {
		t.Errorf("FQDN Type() = %q, want %q", got, DestinationTypeFQDN)
	}
	if got := (DestinationSpec{CIDR: &CIDRDestination{Prefixes: []string{"1.2.3.4/32"}}}).Type(); got != DestinationTypeCIDR {
		t.Errorf("CIDR Type() = %q, want %q", got, DestinationTypeCIDR)
	}
	if got := (DestinationSpec{Pod: &PodDestination{Targets: []PodTarget{{}}}}).Type(); got != DestinationTypePod {
		t.Errorf("Pod Type() = %q, want %q", got, DestinationTypePod)
	}
	if got := (DestinationSpec{}).Type(); got != "" {
		t.Errorf("empty DestinationSpec.Type() = %q, want empty", got)
	}
}

func TestCRDManifestMatchesGoTypesAndSecurityInvariants(t *testing.T) {
	t.Parallel()

	crdPath := filepath.Join("..", "..", "deploy", "helm", "crds", "karinokagi.jjgadgets.tech_networkaccessrequests.yaml")
	rawYAML, err := os.ReadFile(crdPath)
	if err != nil {
		t.Fatalf("read CRD YAML %s: %v", crdPath, err)
	}

	lowerRaw := strings.ToLower(string(rawYAML))
	if strings.Contains(lowerRaw, "userprompt") || strings.Contains(lowerRaw, "user_prompt") {
		t.Fatalf("privacy violation: CRD YAML must NOT contain any userPrompt field")
	}
	if strings.Contains(lowerRaw, "aggregate-to-view") || strings.Contains(lowerRaw, "aggregate-to-edit") {
		t.Fatalf("RBAC isolation violation: CRD YAML must NOT contain aggregate-to-view or aggregate-to-edit labels")
	}

	jsonBytes, err := yaml.ToJSON(rawYAML)
	if err != nil {
		t.Fatalf("CRD YAML to JSON error: %v", err)
	}

	var crd struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			Group string `json:"group"`
			Scope string `json:"scope"`
			Names struct {
				Plural     string   `json:"plural"`
				Singular   string   `json:"singular"`
				Kind       string   `json:"kind"`
				ListKind   string   `json:"listKind"`
				ShortNames []string `json:"shortNames"`
			} `json:"names"`
			Versions []struct {
				Name                     string         `json:"name"`
				Served                   bool           `json:"served"`
				Storage                  bool           `json:"storage"`
				Subresources             map[string]any `json:"subresources"`
				AdditionalPrinterColumns []struct {
					Name     string `json:"name"`
					Type     string `json:"type"`
					JSONPath string `json:"jsonPath"`
				} `json:"additionalPrinterColumns"`
				Schema struct {
					OpenAPIV3Schema map[string]any `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(jsonBytes, &crd); err != nil {
		t.Fatalf("unmarshal CRD JSON: %v", err)
	}

	if crd.APIVersion != "apiextensions.k8s.io/v1" || crd.Kind != "CustomResourceDefinition" {
		t.Errorf("CRD header = %s/%s", crd.APIVersion, crd.Kind)
	}
	if crd.Metadata.Name != "networkaccessrequests.karinokagi.jjgadgets.tech" {
		t.Errorf("CRD metadata.name = %q", crd.Metadata.Name)
	}
	if crd.Metadata.Labels["app.kubernetes.io/managed-by"] != "karinokagi" {
		t.Errorf("CRD missing app.kubernetes.io/managed-by: karinokagi label: %v", crd.Metadata.Labels)
	}
	if crd.Spec.Group != "karinokagi.jjgadgets.tech" {
		t.Errorf("CRD spec.group = %q", crd.Spec.Group)
	}
	if crd.Spec.Scope != "Namespaced" {
		t.Errorf("CRD spec.scope = %q, want Namespaced", crd.Spec.Scope)
	}
	if crd.Spec.Names.Kind != "NetworkAccessRequest" || crd.Spec.Names.Plural != "networkaccessrequests" || !slices.Contains(crd.Spec.Names.ShortNames, "nar") {
		t.Errorf("CRD spec.names = %+v", crd.Spec.Names)
	}
	if len(crd.Spec.Versions) != 1 || crd.Spec.Versions[0].Name != "v1alpha1" || !crd.Spec.Versions[0].Served || !crd.Spec.Versions[0].Storage {
		t.Fatalf("unexpected CRD versions: %+v", crd.Spec.Versions)
	}

	v := crd.Spec.Versions[0]
	if _, hasStatusSub := v.Subresources["status"]; !hasStatusSub {
		t.Errorf("CRD missing status subresource")
	}

	// Verify exact 7 printer columns from PLAN.md §7.1.
	wantCols := []string{"SOURCE POD", "DEST TYPE", "PHASE", "VALIDITY", "REVIEWER", "EXPIRES AT", "AGE"}
	gotCols := make([]string, 0, len(v.AdditionalPrinterColumns))
	for _, col := range v.AdditionalPrinterColumns {
		gotCols = append(gotCols, col.Name)
	}
	if !slices.Equal(gotCols, wantCols) {
		t.Errorf("printer columns = %v, want %v", gotCols, wantCols)
	}

	// Verify OpenAPI v3 schema spec and status properties cover every Go struct JSON tag recursively.
	rootProps := v.Schema.OpenAPIV3Schema["properties"].(map[string]any)
	specSchema := rootProps["spec"].(map[string]any)
	statusSchema := rootProps["status"].(map[string]any)

	// Verify x-kubernetes-validations CEL rule enforces destinationType parity.
	rawRules, ok := specSchema["x-kubernetes-validations"].([]any)
	if !ok || len(rawRules) == 0 {
		t.Fatalf("CRD spec missing x-kubernetes-validations CEL rule")
	}
	foundDestTypeRule := false
	for _, item := range rawRules {
		if m, ok := item.(map[string]any); ok {
			if ruleStr, _ := m["rule"].(string); strings.Contains(ruleStr, "self.destinationType") && strings.Contains(ruleStr, "self.destination.fqdn") {
				foundDestTypeRule = true
			}
		}
	}
	if !foundDestTypeRule {
		t.Errorf("CRD spec missing destinationType consistency CEL rule: %v", rawRules)
	}

	assertStructFieldsInSchema(t, reflect.TypeFor[NetworkAccessRequestSpec](), specSchema, "spec")
	assertStructFieldsInSchema(t, reflect.TypeFor[NetworkAccessRequestStatus](), statusSchema, "status")
}

func assertStructFieldsInSchema(t *testing.T, rt reflect.Type, schemaObj map[string]any, prefix string) {
	t.Helper()
	for rt.Kind() == reflect.Pointer {
		rt = rt.Elem()
	}
	if rt.Kind() != reflect.Struct {
		return
	}
	// Skip leaf Kubernetes scalar wrapper structs serialized as strings in OpenAPI.
	if rt == reflect.TypeFor[metav1.Time]() || rt == reflect.TypeFor[metav1.Duration]() {
		return
	}

	schemaProps, ok := schemaObj["properties"].(map[string]any)
	if !ok {
		t.Errorf("CRD OpenAPI schema at %s missing properties object for Go struct %s", prefix, rt.Name())
		return
	}

	for i := range rt.NumField() {
		f := rt.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		propRaw, exists := schemaProps[tag]
		if !exists {
			t.Errorf("CRD OpenAPI schema missing %s.%s (present on Go struct %s)", prefix, tag, rt.Name())
			continue
		}
		propSchema, ok := propRaw.(map[string]any)
		if !ok {
			t.Errorf("CRD OpenAPI schema at %s.%s is not an object", prefix, tag)
			continue
		}

		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch ft.Kind() {
		case reflect.Struct:
			assertStructFieldsInSchema(t, ft, propSchema, prefix+"."+tag)
		case reflect.Slice:
			elem := ft.Elem()
			for elem.Kind() == reflect.Pointer {
				elem = elem.Elem()
			}
			if elem.Kind() == reflect.Struct {
				itemsSchema, ok := propSchema["items"].(map[string]any)
				if !ok {
					t.Errorf("CRD OpenAPI schema at %s.%s missing items object for slice of %s", prefix, tag, elem.Name())
					continue
				}
				assertStructFieldsInSchema(t, elem, itemsSchema, prefix+"."+tag+"[]")
			}
		}
	}
}
