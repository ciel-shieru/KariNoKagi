package admission_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	cradmission "sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"karinokagi.jjgadgets.tech/internal/admission"
	"karinokagi.jjgadgets.tech/internal/config"
)

var uuidV4Regex = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func testConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.AuthorizedSubjectsRaw = []string{"agents:default"}
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	return cfg
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func mustMarshalPod(t *testing.T, pod *corev1.Pod) []byte {
	t.Helper()
	b, err := json.Marshal(pod)
	if err != nil {
		t.Fatalf("marshal pod: %v", err)
	}
	return b
}

func makeCreatePodRequest(t *testing.T, pod *corev1.Pod) cradmission.Request {
	t.Helper()
	return cradmission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			UID: types.UID("req-uid-1"),
			Kind: metav1.GroupVersionKind{
				Group:   "",
				Version: "v1",
				Kind:    "Pod",
			},
			Resource: metav1.GroupVersionResource{
				Group:    "",
				Version:  "v1",
				Resource: "pods",
			},
			Namespace: "agents",
			Name:      pod.Name,
			Operation: admissionv1.Create,
			Object: runtime.RawExtension{
				Raw: mustMarshalPod(t, pod),
			},
		},
	}
}

func baseEnrolledPod(containers ...corev1.Container) *corev1.Pod {
	if len(containers) == 0 {
		containers = []corev1.Container{{Name: "app", Image: "busybox"}}
	}
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "agent-pod",
			Namespace: "agents",
			Labels: map[string]string{
				config.LabelKey(config.DefaultDomainPrefix, config.LabelEnrolledSuffix): "true",
			},
		},
		Spec: corev1.PodSpec{
			Containers: containers,
		},
	}
}

type jsonPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// applyJSONPatchToRaw applies a standard RFC 6902 JSON Patch (add, replace, remove)
// to raw JSON without requiring indirect third-party dependencies.
func applyJSONPatchToRaw(t *testing.T, original []byte, patchBytes []byte) []byte {
	t.Helper()
	var doc any
	dec := json.NewDecoder(bytes.NewReader(original))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("unmarshal original json: %v", err)
	}
	var ops []jsonPatchOp
	patchDec := json.NewDecoder(bytes.NewReader(patchBytes))
	patchDec.UseNumber()
	if err := patchDec.Decode(&ops); err != nil {
		t.Fatalf("unmarshal patch json: %v", err)
	}
	for i, op := range ops {
		tokens := parseJSONPointer(t, op.Path)
		if len(tokens) == 0 {
			t.Fatalf("patch[%d]: root patch not supported", i)
		}
		var err error
		doc, err = applyOp(doc, tokens, op)
		if err != nil {
			t.Fatalf("patch[%d] (%s %s): %v", i, op.Op, op.Path, err)
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal patched json: %v", err)
	}
	return out
}

func parseJSONPointer(t *testing.T, ptr string) []string {
	t.Helper()
	if !strings.HasPrefix(ptr, "/") {
		t.Fatalf("invalid json pointer %q", ptr)
	}
	parts := strings.Split(ptr[1:], "/")
	for i, p := range parts {
		p = strings.ReplaceAll(p, "~1", "/")
		p = strings.ReplaceAll(p, "~0", "~")
		parts[i] = p
	}
	return parts
}

func applyOp(node any, tokens []string, op jsonPatchOp) (any, error) {
	if len(tokens) == 1 {
		key := tokens[0]
		switch container := node.(type) {
		case map[string]any:
			switch op.Op {
			case "add", "replace":
				if op.Op == "replace" {
					if _, exists := container[key]; !exists {
						return nil, errors.New("replace target key does not exist: " + key)
					}
				}
				container[key] = op.Value
				return container, nil
			case "remove":
				if _, exists := container[key]; !exists {
					return nil, errors.New("remove target key does not exist: " + key)
				}
				delete(container, key)
				return container, nil
			default:
				return nil, errors.New("unsupported patch op: " + op.Op)
			}
		case []any:
			switch op.Op {
			case "add":
				if key == "-" {
					return append(container, op.Value), nil
				}
				idx, err := strconv.Atoi(key)
				if err != nil || idx < 0 || idx > len(container) {
					return nil, errors.New("invalid array add index: " + key)
				}
				container = append(container, nil)
				copy(container[idx+1:], container[idx:])
				container[idx] = op.Value
				return container, nil
			case "replace":
				idx, err := strconv.Atoi(key)
				if err != nil || idx < 0 || idx >= len(container) {
					return nil, errors.New("invalid array replace index: " + key)
				}
				container[idx] = op.Value
				return container, nil
			case "remove":
				idx, err := strconv.Atoi(key)
				if err != nil || idx < 0 || idx >= len(container) {
					return nil, errors.New("invalid array remove index: " + key)
				}
				return append(container[:idx], container[idx+1:]...), nil
			default:
				return nil, errors.New("unsupported patch op: " + op.Op)
			}
		default:
			return nil, errors.New("cannot index non-container node at " + key)
		}
	}

	key := tokens[0]
	switch container := node.(type) {
	case map[string]any:
		child, exists := container[key]
		if !exists {
			return nil, errors.New("missing intermediate object key: " + key)
		}
		updated, err := applyOp(child, tokens[1:], op)
		if err != nil {
			return nil, err
		}
		container[key] = updated
		return container, nil
	case []any:
		idx, err := strconv.Atoi(key)
		if err != nil || idx < 0 || idx >= len(container) {
			return nil, errors.New("invalid intermediate array index: " + key)
		}
		updated, err := applyOp(container[idx], tokens[1:], op)
		if err != nil {
			return nil, err
		}
		container[idx] = updated
		return container, nil
	default:
		return nil, errors.New("cannot traverse non-container node at " + key)
	}
}

func applyResponseToPod(t *testing.T, raw []byte, resp cradmission.Response) *corev1.Pod {
	t.Helper()
	if !resp.Allowed {
		t.Fatalf("expected Allowed=true, got Allowed=false (result=%+v)", resp.Result)
	}
	if resp.PatchType == nil || *resp.PatchType != admissionv1.PatchTypeJSONPatch {
		t.Fatalf("expected PatchTypeJSONPatch, got %v", resp.PatchType)
	}
	patchBytes := resp.Patch
	if len(patchBytes) == 0 && len(resp.Patches) > 0 {
		var err error
		patchBytes, err = json.Marshal(resp.Patches)
		if err != nil {
			t.Fatalf("marshal patches: %v", err)
		}
	}
	if len(patchBytes) == 0 {
		t.Fatal("expected non-empty JSON patch")
	}
	patchedRaw := applyJSONPatchToRaw(t, raw, patchBytes)
	var out corev1.Pod
	if err := json.Unmarshal(patchedRaw, &out); err != nil {
		t.Fatalf("unmarshal patched pod: %v", err)
	}
	return &out
}

func hasTokenMount(mounts []corev1.VolumeMount) (corev1.VolumeMount, bool) {
	for _, m := range mounts {
		if m.Name == config.TokenVolumeName {
			return m, true
		}
	}
	return corev1.VolumeMount{}, false
}

func findTokenVolume(volumes []corev1.Volume) (corev1.Volume, bool) {
	for _, v := range volumes {
		if v.Name == config.TokenVolumeName {
			return v, true
		}
	}
	return corev1.Volume{}, false
}

func TestNewPodMutatorValidation(t *testing.T) {
	t.Run("nil config fails closed", func(t *testing.T) {
		if _, err := admission.NewPodMutator(nil, discardLogger()); err == nil {
			t.Fatal("expected error for nil config")
		}
	})

	t.Run("empty allowed audiences fails closed", func(t *testing.T) {
		cfg := testConfig()
		cfg.AllowedAudiences = nil
		if _, err := admission.NewPodMutator(cfg, discardLogger()); err == nil {
			t.Fatal("expected error for empty AllowedAudiences")
		}
	})

	t.Run("whitespace primary audience fails closed", func(t *testing.T) {
		cfg := testConfig()
		cfg.AllowedAudiences = []string{"   "}
		if _, err := admission.NewPodMutator(cfg, discardLogger()); err == nil {
			t.Fatal("expected error for blank primary audience")
		}
	})

	t.Run("out of range token expiration fails closed", func(t *testing.T) {
		for _, exp := range []int64{0, 599, 3601} {
			cfg := testConfig()
			cfg.TokenExpirationSeconds = exp
			if _, err := admission.NewPodMutator(cfg, discardLogger()); err == nil {
				t.Fatalf("expected error for TokenExpirationSeconds=%d", exp)
			}
		}
	})

	t.Run("non-readonly token file mode fails closed", func(t *testing.T) {
		for _, mode := range []int32{0, 0o644, 0o600, 0o040, 0o777} {
			cfg := testConfig()
			cfg.TokenFileMode = mode
			if _, err := admission.NewPodMutator(cfg, discardLogger()); err == nil {
				t.Fatalf("expected error for TokenFileMode=%#o", mode)
			}
		}
	})

	t.Run("valid config with nil logger succeeds", func(t *testing.T) {
		m, err := admission.NewPodMutator(testConfig(), nil)
		if err != nil || m == nil {
			t.Fatalf("expected success, got mutator=%v err=%v", m, err)
		}
	})
}

func TestPodMutatorUnconditionalUUIDv4Overwrite(t *testing.T) {
	cfg := testConfig()
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	podIDKey := cfg.LabelKey(config.LabelPodIDSuffix)
	forgedID := "11111111-2222-4333-8444-555555555555"

	pod := baseEnrolledPod()
	pod.Labels[podIDKey] = forgedID

	req := makeCreatePodRequest(t, pod)
	resp := mutator.Handle(context.Background(), req)
	patched := applyResponseToPod(t, req.Object.Raw, resp)

	gotID := patched.Labels[podIDKey]
	if !uuidV4Regex.MatchString(gotID) {
		t.Fatalf("expected lowercase RFC 4122 UUIDv4 pod-id, got %q", gotID)
	}
	if gotID == forgedID {
		t.Fatalf("forged pod-id %q was NOT overwritten", forgedID)
	}

	// Second mutation must produce a fresh distinct UUIDv4.
	resp2 := mutator.Handle(context.Background(), req)
	patched2 := applyResponseToPod(t, req.Object.Raw, resp2)
	if patched2.Labels[podIDKey] == gotID {
		t.Fatalf("expected fresh UUIDv4 on each call, got duplicate %q", gotID)
	}
}

func TestPodMutatorFailClosedOnInvalidRequests(t *testing.T) {
	cfg := testConfig()
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	enrolledKey := cfg.LabelKey(config.LabelEnrolledSuffix)

	tests := []struct {
		name string
		req  func() cradmission.Request
	}{
		{
			name: "nil metadata labels",
			req: func() cradmission.Request {
				p := &corev1.Pod{
					TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
					ObjectMeta: metav1.ObjectMeta{Name: "no-labels"},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "busybox"}}},
				}
				return makeCreatePodRequest(t, p)
			},
		},
		{
			name: "missing enrolled label",
			req: func() cradmission.Request {
				p := baseEnrolledPod()
				delete(p.Labels, enrolledKey)
				p.Labels["app"] = "demo"
				return makeCreatePodRequest(t, p)
			},
		},
		{
			name: "enrolled label false",
			req: func() cradmission.Request {
				p := baseEnrolledPod()
				p.Labels[enrolledKey] = "false"
				return makeCreatePodRequest(t, p)
			},
		},
		{
			name: "enrolled label uppercase True",
			req: func() cradmission.Request {
				p := baseEnrolledPod()
				p.Labels[enrolledKey] = "True"
				return makeCreatePodRequest(t, p)
			},
		},
		{
			name: "UPDATE operation rejected",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Operation = admissionv1.Update
				return r
			},
		},
		{
			name: "DELETE operation rejected",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Operation = admissionv1.Delete
				return r
			},
		},
		{
			name: "CONNECT operation rejected",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Operation = admissionv1.Connect
				return r
			},
		},
		{
			name: "non-Pod kind rejected",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Kind = metav1.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}
				return r
			},
		},
		{
			name: "wrong group for Pod kind rejected",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Kind = metav1.GroupVersionKind{Group: "custom", Version: "v1", Kind: "Pod"}
				return r
			},
		},
		{
			name: "wrong resource rejected",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Resource = metav1.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"}
				return r
			},
		},
		{
			name: "subresource rejected",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.SubResource = "ephemeralcontainers"
				return r
			},
		},
		{
			name: "empty raw object",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Object.Raw = nil
				return r
			},
		},
		{
			name: "malformed JSON",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Object.Raw = []byte(`{"metadata": {broken`)
				return r
			},
		},
		{
			name: "JSON null object",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Object.Raw = []byte(`null`)
				return r
			},
		},
		{
			name: "JSON array object",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Object.Raw = []byte(`[]`)
				return r
			},
		},
		{
			name: "trailing JSON object",
			req: func() cradmission.Request {
				r := makeCreatePodRequest(t, baseEnrolledPod())
				r.Object.Raw = append(r.Object.Raw, []byte(`{}`)...)
				return r
			},
		},
		{
			name: "zero containers pod rejected",
			req: func() cradmission.Request {
				p := baseEnrolledPod()
				p.Spec.Containers = nil
				return makeCreatePodRequest(t, p)
			},
		},
		{
			name: "mismatched embedded Kind in payload",
			req: func() cradmission.Request {
				p := baseEnrolledPod()
				p.Kind = "ConfigMap"
				return makeCreatePodRequest(t, p)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := mutator.Handle(context.Background(), tc.req())
			if resp.Allowed {
				t.Fatalf("expected Allowed=false for %s, got Allowed=true", tc.name)
			}
			if resp.Result == nil || resp.Result.Message == "" {
				t.Fatalf("expected non-empty denial message, got %+v", resp.Result)
			}
		})
	}

	t.Run("nil mutator receiver fails closed", func(t *testing.T) {
		var nilMutator *admission.PodMutator
		resp := nilMutator.Handle(context.Background(), makeCreatePodRequest(t, baseEnrolledPod()))
		if resp.Allowed {
			t.Fatal("expected nil mutator to fail closed")
		}
	})
}

func TestPodMutatorCollisionFailClose(t *testing.T) {
	cfg := testConfig()
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	t.Run("existing karinokagi-token volume rejected", func(t *testing.T) {
		pod := baseEnrolledPod()
		pod.Spec.Volumes = []corev1.Volume{{
			Name:         config.TokenVolumeName,
			VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
		}}
		resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
		if resp.Allowed {
			t.Fatal("expected collision rejection for pre-existing karinokagi-token volume")
		}
	})

	t.Run("existing karinokagi-token volumeMount name rejected", func(t *testing.T) {
		pod := baseEnrolledPod(corev1.Container{
			Name:  "app",
			Image: "busybox",
			VolumeMounts: []corev1.VolumeMount{{
				Name:      config.TokenVolumeName,
				MountPath: "/mnt/other",
			}},
		})
		resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
		if resp.Allowed {
			t.Fatal("expected collision rejection for pre-existing karinokagi-token volumeMount")
		}
	})

	collidingPaths := []string{
		"/",
		"/var",
		"/var/run",
		"/var/run/secrets",
		"/var/run/secrets/",
		"/var/run/secrets/karinokagi",
		"/var/run/secrets/karinokagi/",
		"/var/run/secrets/karinokagi/token",
		"/var/run/secrets/karinokagi/nested/path",
		"/var/run/secrets/foo/../karinokagi",
		"/var/run/secrets/karinokagi/..",
		"/var/run/secrets/./karinokagi/token",
		"var/run/secrets/karinokagi",
		"karinokagi",
		"tmp/foo",
		" /app/data",
		"/app/data ",
		"/app/data\n",
		"/app/data\t",
		"/app/data\x00",
		"/app/data\x7f",
		"",
		"   ",
	}

	for _, mp := range collidingPaths {
		t.Run("container mount collision "+strconv.Quote(mp), func(t *testing.T) {
			pod := baseEnrolledPod(corev1.Container{
				Name:  "app",
				Image: "busybox",
				VolumeMounts: []corev1.VolumeMount{{
					Name:      "data",
					MountPath: mp,
				}},
			})
			resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
			if resp.Allowed {
				t.Fatalf("expected collision rejection for container mountPath %q", mp)
			}
		})

		t.Run("initContainer mount collision "+strconv.Quote(mp), func(t *testing.T) {
			pod := baseEnrolledPod()
			pod.Spec.InitContainers = []corev1.Container{{
				Name:  "init",
				Image: "busybox",
				VolumeMounts: []corev1.VolumeMount{{
					Name:      "data",
					MountPath: mp,
				}},
			}}
			resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
			if resp.Allowed {
				t.Fatalf("expected collision rejection for initContainer mountPath %q", mp)
			}
		})

		t.Run("ephemeralContainer mount collision "+strconv.Quote(mp), func(t *testing.T) {
			pod := baseEnrolledPod()
			pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{
				EphemeralContainerCommon: corev1.EphemeralContainerCommon{
					Name:  "debug",
					Image: "busybox",
					VolumeMounts: []corev1.VolumeMount{{
						Name:      "data",
						MountPath: mp,
					}},
				},
			}}
			resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
			if resp.Allowed {
				t.Fatalf("expected collision rejection for ephemeralContainer mountPath %q", mp)
			}
		})
	}

	deviceCollidingPaths := []string{
		"/",
		"/var/run/secrets",
		"/var/run/secrets/karinokagi",
		"/var/run/secrets/karinokagi/token",
		"karinokagi",
		"tmp/dev",
		"/dev/xvda\n",
		" /dev/xvda",
		"",
	}

	for _, dp := range deviceCollidingPaths {
		t.Run("container volumeDevice collision "+strconv.Quote(dp), func(t *testing.T) {
			pod := baseEnrolledPod(corev1.Container{
				Name:  "app",
				Image: "busybox",
				VolumeDevices: []corev1.VolumeDevice{{
					Name:       "blk",
					DevicePath: dp,
				}},
			})
			resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
			if resp.Allowed {
				t.Fatalf("expected collision rejection for container devicePath %q", dp)
			}
		})

		t.Run("initContainer volumeDevice collision "+strconv.Quote(dp), func(t *testing.T) {
			pod := baseEnrolledPod()
			pod.Spec.InitContainers = []corev1.Container{{
				Name:  "init",
				Image: "busybox",
				VolumeDevices: []corev1.VolumeDevice{{
					Name:       "blk",
					DevicePath: dp,
				}},
			}}
			resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
			if resp.Allowed {
				t.Fatalf("expected collision rejection for initContainer devicePath %q", dp)
			}
		})

		t.Run("ephemeralContainer volumeDevice collision "+strconv.Quote(dp), func(t *testing.T) {
			pod := baseEnrolledPod()
			pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{
				EphemeralContainerCommon: corev1.EphemeralContainerCommon{
					Name:  "debug",
					Image: "busybox",
					VolumeDevices: []corev1.VolumeDevice{{
						Name:       "blk",
						DevicePath: dp,
					}},
				},
			}}
			resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
			if resp.Allowed {
				t.Fatalf("expected collision rejection for ephemeralContainer devicePath %q", dp)
			}
		})
	}

	t.Run("volumeDevice referencing karinokagi-token name rejected across container types", func(t *testing.T) {
		p1 := baseEnrolledPod(corev1.Container{
			Name:          "app",
			Image:         "busybox",
			VolumeDevices: []corev1.VolumeDevice{{Name: config.TokenVolumeName, DevicePath: "/dev/xvda"}},
		})
		if mutator.Handle(context.Background(), makeCreatePodRequest(t, p1)).Allowed {
			t.Fatal("expected rejection for container volumeDevice named karinokagi-token")
		}

		p2 := baseEnrolledPod()
		p2.Spec.InitContainers = []corev1.Container{{
			Name:          "init",
			Image:         "busybox",
			VolumeDevices: []corev1.VolumeDevice{{Name: config.TokenVolumeName, DevicePath: "/dev/xvda"}},
		}}
		if mutator.Handle(context.Background(), makeCreatePodRequest(t, p2)).Allowed {
			t.Fatal("expected rejection for initContainer volumeDevice named karinokagi-token")
		}

		p3 := baseEnrolledPod()
		p3.Spec.EphemeralContainers = []corev1.EphemeralContainer{{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name:          "debug",
				Image:         "busybox",
				VolumeDevices: []corev1.VolumeDevice{{Name: config.TokenVolumeName, DevicePath: "/dev/xvda"}},
			},
		}}
		if mutator.Handle(context.Background(), makeCreatePodRequest(t, p3)).Allowed {
			t.Fatal("expected rejection for ephemeralContainer volumeDevice named karinokagi-token")
		}
	})

	t.Run("non-colliding volumeDevice allowed", func(t *testing.T) {
		pod := baseEnrolledPod(corev1.Container{
			Name:          "app",
			Image:         "busybox",
			VolumeDevices: []corev1.VolumeDevice{{Name: "blk", DevicePath: "/dev/xvda"}},
		})
		req := makeCreatePodRequest(t, pod)
		resp := mutator.Handle(context.Background(), req)
		patched := applyResponseToPod(t, req.Object.Raw, resp)
		if len(patched.Spec.Containers[0].VolumeDevices) != 1 || patched.Spec.Containers[0].VolumeDevices[0].DevicePath != "/dev/xvda" {
			t.Fatalf("expected non-colliding volumeDevice preserved, got %+v", patched.Spec.Containers[0].VolumeDevices)
		}
	})

	nonCollidingPaths := []string{
		"/var/run/secrets/kubernetes.io/serviceaccount",
		"/var/run/secrets/karinokagi-other",
		"/var/run/secret",
		"/tmp/karinokagi",
		"/app/data",
	}

	for _, mp := range nonCollidingPaths {
		t.Run("sibling mount allowed "+mp, func(t *testing.T) {
			pod := baseEnrolledPod(corev1.Container{
				Name:  "app",
				Image: "busybox",
				VolumeMounts: []corev1.VolumeMount{{
					Name:      "existing",
					MountPath: mp,
				}},
			})
			pod.Spec.Volumes = []corev1.Volume{{
				Name:         "existing",
				VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
			}}
			req := makeCreatePodRequest(t, pod)
			resp := mutator.Handle(context.Background(), req)
			patched := applyResponseToPod(t, req.Object.Raw, resp)
			if len(patched.Spec.Volumes) != 2 {
				t.Fatalf("expected 2 volumes (existing + token), got %d", len(patched.Spec.Volumes))
			}
			if len(patched.Spec.Containers[0].VolumeMounts) != 2 {
				t.Fatalf("expected 2 volumeMounts, got %d", len(patched.Spec.Containers[0].VolumeMounts))
			}
		})
	}
}

func TestPodMutatorSplitTrustMounting(t *testing.T) {
	cfg := testConfig()
	cfg.TokenFileMode = 0o400
	cfg.TokenExpirationSeconds = 1200
	cfg.AllowedAudiences = []string{"custom.aud.example", "legacy.aud.example"}
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	containersAnn := cfg.AnnotationKey(config.AnnotationContainersSuffix)
	initContainersAnn := cfg.AnnotationKey(config.AnnotationInitContainersSuffix)

	t.Run("single-container pod without annotation mounts into containers[0] and not initContainers", func(t *testing.T) {
		pod := baseEnrolledPod(corev1.Container{Name: "agent", Image: "busybox"})
		pod.Spec.InitContainers = []corev1.Container{{Name: "init-setup", Image: "busybox"}}

		req := makeCreatePodRequest(t, pod)
		resp := mutator.Handle(context.Background(), req)
		patched := applyResponseToPod(t, req.Object.Raw, resp)

		// Verify projected volume details.
		vol, ok := findTokenVolume(patched.Spec.Volumes)
		if !ok {
			t.Fatal("expected karinokagi-token volume to be injected")
		}
		if vol.Projected == nil {
			t.Fatal("expected projected volume source")
		}
		if vol.Projected.DefaultMode == nil || *vol.Projected.DefaultMode != 0o400 {
			t.Fatalf("expected DefaultMode 0400, got %v", vol.Projected.DefaultMode)
		}
		if len(vol.Projected.Sources) != 1 || vol.Projected.Sources[0].ServiceAccountToken == nil {
			t.Fatalf("expected 1 ServiceAccountToken projection, got %+v", vol.Projected.Sources)
		}
		sat := vol.Projected.Sources[0].ServiceAccountToken
		if sat.Audience != "custom.aud.example" {
			t.Fatalf("expected audience custom.aud.example, got %q", sat.Audience)
		}
		if sat.Path != config.TokenFileName {
			t.Fatalf("expected path %q, got %q", config.TokenFileName, sat.Path)
		}
		if sat.ExpirationSeconds == nil || *sat.ExpirationSeconds != 1200 {
			t.Fatalf("expected expirationSeconds 1200, got %v", sat.ExpirationSeconds)
		}

		// Verify container[0] mount.
		vm, ok := hasTokenMount(patched.Spec.Containers[0].VolumeMounts)
		if !ok {
			t.Fatal("expected token mount in containers[0]")
		}
		if vm.MountPath != config.TokenMountPath || !vm.ReadOnly {
			t.Fatalf("unexpected volumeMount: %+v", vm)
		}

		// Verify initContainer was NOT mounted.
		if _, ok := hasTokenMount(patched.Spec.InitContainers[0].VolumeMounts); ok {
			t.Fatal("initContainer must NOT receive token mount without explicit annotation")
		}
	})

	t.Run("single-container pod with matching containers annotation allowed", func(t *testing.T) {
		pod := baseEnrolledPod(corev1.Container{Name: "agent", Image: "busybox"})
		pod.Annotations = map[string]string{containersAnn: " agent "}

		req := makeCreatePodRequest(t, pod)
		resp := mutator.Handle(context.Background(), req)
		patched := applyResponseToPod(t, req.Object.Raw, resp)
		if _, ok := hasTokenMount(patched.Spec.Containers[0].VolumeMounts); !ok {
			t.Fatal("expected token mount in containers[0]")
		}
	})

	t.Run("single-container pod with mismatched or invalid containers annotation fails closed", func(t *testing.T) {
		for _, val := range []string{"", "   ", "other", "agent,other", "agent,agent", "agent,", ",agent"} {
			pod := baseEnrolledPod(corev1.Container{Name: "agent", Image: "busybox"})
			pod.Annotations = map[string]string{containersAnn: val}
			resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
			if resp.Allowed {
				t.Fatalf("expected denial for single-container annotation %q", val)
			}
		}
	})

	t.Run("multi-container pod requires explicit valid containers annotation", func(t *testing.T) {
		badCases := []struct {
			name string
			anns map[string]string
		}{
			{name: "missing annotation", anns: nil},
			{name: "empty annotation", anns: map[string]string{containersAnn: ""}},
			{name: "whitespace annotation", anns: map[string]string{containersAnn: "   "}},
			{name: "trailing comma", anns: map[string]string{containersAnn: "app,"}},
			{name: "leading comma", anns: map[string]string{containersAnn: ",app"}},
			{name: "blank middle entry", anns: map[string]string{containersAnn: "app, ,agent"}},
			{name: "duplicate entry", anns: map[string]string{containersAnn: "app,app"}},
			{name: "unknown container", anns: map[string]string{containersAnn: "app,ghost"}},
			{name: "init container named in containers", anns: map[string]string{containersAnn: "init-a"}},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				pod := baseEnrolledPod(
					corev1.Container{Name: "app", Image: "busybox"},
					corev1.Container{Name: "sidecar", Image: "busybox"},
					corev1.Container{Name: "agent", Image: "busybox"},
				)
				pod.Spec.InitContainers = []corev1.Container{{Name: "init-a", Image: "busybox"}}
				pod.Annotations = tc.anns
				resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
				if resp.Allowed {
					t.Fatalf("expected denial for multi-container case %q", tc.name)
				}
			})
		}
	})

	t.Run("multi-container pod mounts ONLY into explicitly listed containers and initContainers", func(t *testing.T) {
		pod := baseEnrolledPod(
			corev1.Container{Name: "app", Image: "busybox"},
			corev1.Container{Name: "untrusted-sidecar", Image: "busybox"},
			corev1.Container{Name: "agent", Image: "busybox"},
		)
		pod.Spec.InitContainers = []corev1.Container{
			{Name: "init-untrusted", Image: "busybox"},
			{Name: "init-agent", Image: "busybox"},
		}
		pod.Annotations = map[string]string{
			containersAnn:     "app, agent",
			initContainersAnn: "init-agent",
		}

		req := makeCreatePodRequest(t, pod)
		resp := mutator.Handle(context.Background(), req)
		patched := applyResponseToPod(t, req.Object.Raw, resp)

		if _, ok := hasTokenMount(patched.Spec.Containers[0].VolumeMounts); !ok {
			t.Fatal("expected mount in app")
		}
		if _, ok := hasTokenMount(patched.Spec.Containers[1].VolumeMounts); ok {
			t.Fatal("untrusted-sidecar must NOT receive token mount")
		}
		if _, ok := hasTokenMount(patched.Spec.Containers[2].VolumeMounts); !ok {
			t.Fatal("expected mount in agent")
		}
		if _, ok := hasTokenMount(patched.Spec.InitContainers[0].VolumeMounts); ok {
			t.Fatal("init-untrusted must NOT receive token mount")
		}
		vm, ok := hasTokenMount(patched.Spec.InitContainers[1].VolumeMounts)
		if !ok || vm.MountPath != config.TokenMountPath || !vm.ReadOnly {
			t.Fatalf("expected read-only token mount in init-agent, got ok=%v vm=%+v", ok, vm)
		}
	})

	t.Run("invalid init-containers annotation fails closed", func(t *testing.T) {
		for _, val := range []string{"", "   ", "missing-init", "init-a,", ",init-a", "init-a,init-a", "app"} {
			pod := baseEnrolledPod(corev1.Container{Name: "app", Image: "busybox"})
			pod.Spec.InitContainers = []corev1.Container{{Name: "init-a", Image: "busybox"}}
			pod.Annotations = map[string]string{initContainersAnn: val}
			resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
			if resp.Allowed {
				t.Fatalf("expected denial for init-containers annotation %q", val)
			}
		}
	})

	t.Run("init-containers annotation on pod with zero initContainers fails closed", func(t *testing.T) {
		pod := baseEnrolledPod(corev1.Container{Name: "app", Image: "busybox"})
		pod.Annotations = map[string]string{initContainersAnn: "init-a"}
		resp := mutator.Handle(context.Background(), makeCreatePodRequest(t, pod))
		if resp.Allowed {
			t.Fatal("expected denial when init-containers names container on pod without initContainers")
		}
	})
}

func TestPodMutatorCustomDomainPrefix(t *testing.T) {
	cfg := testConfig()
	cfg.DomainPrefix = "custom.example.org"
	cfg.AllowedAudiences = []string{"custom.example.org"}
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	pod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "custom-domain-pod",
			Labels: map[string]string{
				"custom.example.org/enrolled": "true",
			},
			Annotations: map[string]string{
				"custom.example.org/containers": "a",
			},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "a", Image: "busybox"},
				{Name: "b", Image: "busybox"},
			},
		},
	}

	req := makeCreatePodRequest(t, pod)
	resp := mutator.Handle(context.Background(), req)
	patched := applyResponseToPod(t, req.Object.Raw, resp)

	gotID := patched.Labels["custom.example.org/pod-id"]
	if !uuidV4Regex.MatchString(gotID) {
		t.Fatalf("expected UUIDv4 under custom domain prefix, got %q", gotID)
	}
	if _, ok := patched.Labels["karinokagi.jjgadgets.tech/pod-id"]; ok {
		t.Fatal("must not write default domain prefix label when custom DomainPrefix is configured")
	}
	if _, ok := hasTokenMount(patched.Spec.Containers[0].VolumeMounts); !ok {
		t.Fatal("expected token mount in container a")
	}
	if _, ok := hasTokenMount(patched.Spec.Containers[1].VolumeMounts); ok {
		t.Fatal("container b must not receive token mount")
	}
}

func TestPodMutatorPreservesUnknownJSONFields(t *testing.T) {
	cfg := testConfig()
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	raw := []byte(`{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {
			"name": "future-pod",
			"labels": {
				"karinokagi.jjgadgets.tech/enrolled": "true"
			}
		},
		"spec": {
			"futureField": "keep-me",
			"largeInt": 1000000000,
			"largeInt64": 9007199254740993,
			"exactFloat": 1.50,
			"volumes": [
				{"name": "existing", "emptyDir": {}, "futureVolumeField": "keep-vol"}
			],
			"containers": [
				{"name": "app", "image": "busybox", "futureContainerField": "keep-container"}
			]
		}
	}`)

	req := cradmission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			UID:       "req-future",
			Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
			Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
			Operation: admissionv1.Create,
			Object:    runtime.RawExtension{Raw: raw},
		},
	}

	resp := mutator.Handle(context.Background(), req)
	if !resp.Allowed {
		t.Fatalf("expected allowed, got %+v", resp.Result)
	}

	// Verify RFC 6902 JSONPatch does not emit spurious replace/remove ops on
	// untouched numeric fields (ADR 0019 PreserveNumbers: true).
	var patchOps []jsonPatchOp
	if err := json.Unmarshal(resp.Patch, &patchOps); err != nil {
		t.Fatalf("unmarshal resp.Patch: %v", err)
	}
	for _, op := range patchOps {
		for _, forbiddenPath := range []string{"/spec/largeInt", "/spec/largeInt64", "/spec/exactFloat"} {
			if op.Path == forbiddenPath || strings.HasPrefix(op.Path, forbiddenPath+"/") {
				t.Fatalf("resp.Patch unexpectedly touched untouched numeric field %q: %+v", forbiddenPath, op)
			}
		}
	}

	patchedRaw := applyJSONPatchToRaw(t, raw, resp.Patch)
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(patchedRaw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("unmarshal patched raw: %v", err)
	}
	specMap, ok := doc["spec"].(map[string]any)
	if !ok || specMap["futureField"] != "keep-me" {
		t.Fatalf("expected unknown futureField to be preserved, got spec=%+v", doc["spec"])
	}
	for field, wantLex := range map[string]string{
		"largeInt":   "1000000000",
		"largeInt64": "9007199254740993",
		"exactFloat": "1.50",
	} {
		if num, ok := specMap[field].(json.Number); !ok || num.String() != wantLex {
			t.Fatalf("expected %s %s preserved verbatim, got %v (%T)", field, wantLex, specMap[field], specMap[field])
		}
	}
	vols, ok := specMap["volumes"].([]any)
	if !ok || len(vols) != 2 {
		t.Fatalf("expected 2 volumes, got %+v", specMap["volumes"])
	}
	if vol0, ok := vols[0].(map[string]any); !ok || vol0["futureVolumeField"] != "keep-vol" {
		t.Fatalf("expected unknown futureVolumeField preserved, got %+v", vols[0])
	}
	containers, ok := specMap["containers"].([]any)
	if !ok || len(containers) != 1 {
		t.Fatalf("expected 1 container, got %+v", specMap["containers"])
	}
	if c0, ok := containers[0].(map[string]any); !ok || c0["futureContainerField"] != "keep-container" {
		t.Fatalf("expected unknown futureContainerField preserved, got %+v", containers[0])
	}
}

func TestPodMutatorStrictJSONAndAntiSmuggling(t *testing.T) {
	cfg := testConfig()
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	makeRawReq := func(raw []byte) cradmission.Request {
		return cradmission.Request{
			AdmissionRequest: admissionv1.AdmissionRequest{
				UID:       "req-strict-json",
				Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
				Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
				Operation: admissionv1.Create,
				Object:    runtime.RawExtension{Raw: raw},
			},
		}
	}

	var deepBuf bytes.Buffer
	deepBuf.WriteString(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"deep","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},"spec":{"containers":[{"name":"app","image":"busybox"}],"extra":`)
	for range 70 {
		deepBuf.WriteString(`{"a":`)
	}
	deepBuf.WriteString(`1`)
	for range 70 {
		deepBuf.WriteString(`}`)
	}
	deepBuf.WriteString(`}}`)

	rejectedCases := []struct {
		name string
		raw  []byte
	}{
		{
			name: "duplicate exact volumes key smuggling",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{
					"volumes":[{"name":"karinokagi-token","emptyDir":{}}],
					"volumes":[],
					"containers":[{"name":"app","image":"busybox"}]
				}
			}`),
		},
		{
			name: "duplicate exact volumeMounts key smuggling",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"containers":[{
					"name":"app","image":"busybox",
					"volumeMounts":[{"name":"evil","mountPath":"/var/run/secrets/karinokagi"}],
					"volumeMounts":[]
				}]}
			}`),
		},
		{
			name: "duplicate exact label key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"false","karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"containers":[{"name":"app","image":"busybox"}]}
			}`),
		},
		{
			name: "case-folded volumeMounts plus VolumeMounts bypass",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"containers":[{
					"name":"app","image":"busybox",
					"volumeMounts":[{"name":"evil1","mountPath":"/var/run/secrets/karinokagi"},{"name":"evil2","mountPath":"/c"}],
					"VolumeMounts":[{"name":"benign","mountPath":"/ok"}]
				}]}
			}`),
		},
		{
			name: "case-folded volumes plus Volumes bypass",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{
					"volumes":[{"name":"karinokagi-token","emptyDir":{}}],
					"Volumes":[],
					"containers":[{"name":"app","image":"busybox"}]
				}
			}`),
		},
		{
			name: "lone non-canonical VolumeMounts key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"containers":[{
					"name":"app","image":"busybox",
					"VolumeMounts":[{"name":"benign","mountPath":"/ok"}]
				}]}
			}`),
		},
		{
			name: "case-folded Containers key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"Containers":[{"name":"app","image":"busybox"}]}
			}`),
		},
		{
			name: "case-folded InitContainers key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{
					"containers":[{"name":"app","image":"busybox"}],
					"InitContainers":[{"name":"init","image":"busybox"}]
				}
			}`),
		},
		{
			name: "case-folded EphemeralContainers key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{
					"containers":[{"name":"app","image":"busybox"}],
					"EphemeralContainers":[{"name":"dbg","image":"busybox"}]
				}
			}`),
		},
		{
			name: "case-folded Labels key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","Labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"containers":[{"name":"app","image":"busybox"}]}
			}`),
		},
		{
			name: "case-folded Annotations key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"},"Annotations":{"karinokagi.jjgadgets.tech/containers":"app"}},
				"spec":{"containers":[{"name":"app","image":"busybox"}]}
			}`),
		},
		{
			name: "case-folded MountPath key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"containers":[{"name":"app","image":"busybox","volumeMounts":[{"name":"d","MountPath":"/ok"}]}]}
			}`),
		},
		{
			name: "case-folded DevicePath key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"containers":[{"name":"app","image":"busybox","volumeDevices":[{"name":"d","DevicePath":"/dev/xvda"}]}]}
			}`),
		},
		{
			name: "case-folded VolumeDevices key",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"containers":[{"name":"app","image":"busybox","VolumeDevices":[{"name":"d","devicePath":"/dev/xvda"}]}]}
			}`),
		},
		{
			name: "excessive JSON nesting depth",
			raw:  deepBuf.Bytes(),
		},
		{
			name: "invalid UTF-8 bytes in raw JSON",
			raw:  []byte("{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"\xff\",\"labels\":{\"karinokagi.jjgadgets.tech/enrolled\":\"true\"}},\"spec\":{\"containers\":[{\"name\":\"app\",\"image\":\"busybox\"}]}}"),
		},
		{
			name: "unicode-escaped duplicate volumes key smuggling",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{
					"volumes":[{"name":"karinokagi-token","emptyDir":{}}],
					"\u0076olumes":[],
					"containers":[{"name":"app","image":"busybox"}]
				}
			}`),
		},
		{
			name: "unicode-escaped duplicate volumeMounts key smuggling",
			raw: []byte(`{
				"apiVersion":"v1","kind":"Pod",
				"metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},
				"spec":{"containers":[{
					"name":"app","image":"busybox",
					"volumeMounts":[{"name":"evil","mountPath":"/var/run/secrets/karinokagi"}],
					"volume\u004dounts":[]
				}]}
			}`),
		},
		{
			name: "trailing JSON object after Pod",
			raw:  []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}{}`),
		},
		{
			name: "trailing number after Pod",
			raw:  []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}} 42`),
		},
		{
			name: "unpaired high UTF-16 surrogate in value",
			raw:  []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"},"annotations":{"note":"\ud800"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}`),
		},
		{
			name: "unpaired low UTF-16 surrogate in value",
			raw:  []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"},"annotations":{"note":"\udc00"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}`),
		},
		{
			name: "unpaired high surrogate followed by plain text",
			raw:  []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"},"annotations":{"note":"\ud800abc"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}`),
		},
		{
			name: "reversed UTF-16 surrogate pair",
			raw:  []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"},"annotations":{"note":"\udc00\ud800"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}`),
		},
		{
			name: "unpaired UTF-16 surrogate in object key",
			raw:  []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"},"annotations":{"\ud801":"x"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}`),
		},
		{
			name: "non-finite overflow number 1e999",
			raw:  []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},"spec":{"extra":1e999,"containers":[{"name":"app","image":"busybox"}]}}`),
		},
		{
			name: "oversized req.Object.Raw exceeding MaxAdmissionBodyBytes",
			raw:  []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"},"annotations":{"pad":"` + strings.Repeat("a", admission.MaxAdmissionBodyBytes+1) + `"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}`),
		},
	}

	for _, tc := range rejectedCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := mutator.Handle(context.Background(), makeRawReq(tc.raw))
			if resp.Allowed {
				t.Fatalf("expected Allowed=false for %s", tc.name)
			}
		})
	}

	t.Run("valid UTF-16 surrogate pair positive control allowed", func(t *testing.T) {
		raw := []byte(`{
			"apiVersion":"v1","kind":"Pod",
			"metadata":{
				"name":"emoji-pod",
				"labels":{"karinokagi.jjgadgets.tech/enrolled":"true"},
				"annotations":{"emoji":"\ud83d\ude00"}
			},
			"spec":{"containers":[{"name":"app","image":"busybox"}]}
		}`)
		resp := mutator.Handle(context.Background(), makeRawReq(raw))
		patched := applyResponseToPod(t, raw, resp)
		if patched.Annotations["emoji"] != "\U0001f600" {
			t.Fatalf("expected valid surrogate pair preserved, got %q", patched.Annotations["emoji"])
		}
	})

	t.Run("strict JSON rejection errors never reflect untrusted markers into response or slog", func(t *testing.T) {
		const marker = "SECRET_ADMISSION_MARKER_7391"
		var logBuf bytes.Buffer
		capturedLogger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		capMutator, err := admission.NewPodMutator(cfg, capturedLogger)
		if err != nil {
			t.Fatalf("NewPodMutator: %v", err)
		}

		payloads := [][]byte{
			[]byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true","` + marker + `":"a","` + marker + `":"b"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}`),
			[]byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},"spec":{"` + marker + `":}}`),
			[]byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}} ` + marker),
			[]byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":{"karinokagi.jjgadgets.tech/enrolled":"true"},"annotations":{"` + marker + `":"\ud800"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}`),
		}
		for i, raw := range payloads {
			resp := capMutator.Handle(context.Background(), makeRawReq(raw))
			if resp.Allowed {
				t.Fatalf("payload[%d]: expected Allowed=false", i)
			}
			if resp.Result != nil && strings.Contains(resp.Result.Message, marker) {
				t.Fatalf("SECURITY VIOLATION: payload[%d] reflected marker into AdmissionResponse.Result.Message: %q", i, resp.Result.Message)
			}
		}
		if strings.Contains(logBuf.String(), marker) {
			t.Fatalf("SECURITY VIOLATION: strict JSON rejection reflected marker into slog output: %s", logBuf.String())
		}
	})

	t.Run("mixed-case user labels and annotations remain allowed", func(t *testing.T) {
		raw := []byte(`{
			"apiVersion":"v1","kind":"Pod",
			"metadata":{
				"name":"mixed-case-user-maps",
				"labels":{
					"karinokagi.jjgadgets.tech/enrolled":"true",
					"CustomKey":"v1",
					"customkey":"v2"
				},
				"annotations":{
					"Team.Example/Owner":"Alice",
					"team.example/owner":"Bob"
				}
			},
			"spec":{"containers":[{"name":"app","image":"busybox"}]}
		}`)
		resp := mutator.Handle(context.Background(), makeRawReq(raw))
		patched := applyResponseToPod(t, raw, resp)
		if patched.Labels["CustomKey"] != "v1" || patched.Labels["customkey"] != "v2" {
			t.Fatalf("expected mixed-case user labels preserved, got %+v", patched.Labels)
		}
		if patched.Annotations["Team.Example/Owner"] != "Alice" || patched.Annotations["team.example/owner"] != "Bob" {
			t.Fatalf("expected mixed-case user annotations preserved, got %+v", patched.Annotations)
		}
	})
}

func TestPodMutatorHandlesExplicitEmptyArraysInRawJSON(t *testing.T) {
	cfg := testConfig()
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	raw := []byte(`{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {
			"name": "empty-arrays-pod",
			"labels": {
				"karinokagi.jjgadgets.tech/enrolled": "true"
			}
		},
		"spec": {
			"volumes": [],
			"containers": [
				{"name": "app", "image": "busybox", "volumeMounts": []}
			]
		}
	}`)

	req := cradmission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			UID:       "req-empty-arrays",
			Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
			Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
			Operation: admissionv1.Create,
			Object:    runtime.RawExtension{Raw: raw},
		},
	}

	resp := mutator.Handle(context.Background(), req)
	patched := applyResponseToPod(t, raw, resp)
	if _, ok := findTokenVolume(patched.Spec.Volumes); !ok {
		t.Fatal("expected karinokagi-token volume after patching empty volumes array")
	}
	if _, ok := hasTokenMount(patched.Spec.Containers[0].VolumeMounts); !ok {
		t.Fatal("expected karinokagi-token mount after patching empty volumeMounts array")
	}
}

func TestPodMutatorConcurrentRaceFree(t *testing.T) {
	cfg := testConfig()
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}

	req := makeCreatePodRequest(t, baseEnrolledPod())
	podIDKey := cfg.LabelKey(config.LabelPodIDSuffix)

	const workers = 32
	ids := make([]string, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			resp := mutator.Handle(context.Background(), req)
			patched := applyResponseToPod(t, req.Object.Raw, resp)
			ids[idx] = patched.Labels[podIDKey]
		}(i)
	}
	wg.Wait()

	seen := make(map[string]struct{}, workers)
	for _, id := range ids {
		if !uuidV4Regex.MatchString(id) {
			t.Fatalf("invalid UUIDv4 %q", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate UUIDv4 generated across concurrent requests: %q", id)
		}
		seen[id] = struct{}{}
	}
}

type panicHandler struct{}

func (panicHandler) Handle(context.Context, cradmission.Request) cradmission.Response {
	panic("simulated webhook panic with secret-token-123")
}

func TestHTTPHandler(t *testing.T) {
	cfg := testConfig()
	mutator, err := admission.NewPodMutator(cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewPodMutator: %v", err)
	}
	handler := admission.NewHTTPHandler(mutator, discardLogger())

	decodeReview := func(t *testing.T, rr *httptest.ResponseRecorder) admissionv1.AdmissionReview {
		t.Helper()
		if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("expected Cache-Control: no-store, got %q", cc)
		}
		if xcto := rr.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
			t.Fatalf("expected X-Content-Type-Options: nosniff, got %q", xcto)
		}
		var rev admissionv1.AdmissionReview
		if err := json.Unmarshal(rr.Body.Bytes(), &rev); err != nil {
			t.Fatalf("unmarshal AdmissionReview response %q: %v", rr.Body.String(), err)
		}
		if rev.Response == nil {
			t.Fatalf("expected non-nil AdmissionReview.Response in %q", rr.Body.String())
		}
		return rev
	}

	t.Run("valid AdmissionReview succeeds with JSONPatch", func(t *testing.T) {
		pod := baseEnrolledPod()
		podRaw := mustMarshalPod(t, pod)
		review := admissionv1.AdmissionReview{
			TypeMeta: metav1.TypeMeta{
				APIVersion: admissionv1.SchemeGroupVersion.String(),
				Kind:       "AdmissionReview",
			},
			Request: &admissionv1.AdmissionRequest{
				UID:       "uid-http-1",
				Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
				Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
				Namespace: "agents",
				Name:      "agent-pod",
				Operation: admissionv1.Create,
				Object:    runtime.RawExtension{Raw: podRaw},
			},
		}
		body, _ := json.Marshal(review)
		req := httptest.NewRequest(http.MethodPost, "/mutate-pod", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rr.Code, rr.Body.String())
		}
		if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("expected application/json Content-Type, got %q", ct)
		}
		out := decodeReview(t, rr)
		if out.APIVersion != admissionv1.SchemeGroupVersion.String() || out.Kind != "AdmissionReview" {
			t.Fatalf("unexpected TypeMeta: %+v", out.TypeMeta)
		}
		if out.Request != nil {
			t.Fatal("response AdmissionReview must not echo Request")
		}
		if out.Response.UID != "uid-http-1" {
			t.Fatalf("expected UID uid-http-1, got %q", out.Response.UID)
		}
		if !out.Response.Allowed {
			t.Fatalf("expected Allowed=true, got %+v", out.Response)
		}
		patched := applyResponseToPod(t, podRaw, cradmission.Response{AdmissionResponse: *out.Response})
		if !uuidV4Regex.MatchString(patched.Labels[cfg.LabelKey(config.LabelPodIDSuffix)]) {
			t.Fatalf("expected valid UUIDv4 pod-id, got %q", patched.Labels[cfg.LabelKey(config.LabelPodIDSuffix)])
		}
	})

	t.Run("denied admission returns 200 with Allowed=false and echoed UID", func(t *testing.T) {
		pod := baseEnrolledPod()
		delete(pod.Labels, cfg.LabelKey(config.LabelEnrolledSuffix))
		review := admissionv1.AdmissionReview{
			TypeMeta: metav1.TypeMeta{APIVersion: admissionv1.SchemeGroupVersion.String(), Kind: "AdmissionReview"},
			Request: &admissionv1.AdmissionRequest{
				UID:       "uid-deny-1",
				Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
				Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
				Operation: admissionv1.Create,
				Object:    runtime.RawExtension{Raw: mustMarshalPod(t, pod)},
			},
		}
		body, _ := json.Marshal(review)
		req := httptest.NewRequest(http.MethodPost, "/mutate-pod", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for admission denial, got %d", rr.Code)
		}
		out := decodeReview(t, rr)
		if out.Response.Allowed {
			t.Fatal("expected Allowed=false")
		}
		if out.Response.UID != "uid-deny-1" {
			t.Fatalf("expected UID uid-deny-1, got %q", out.Response.UID)
		}
	})

	t.Run("non-POST rejected fail-closed with 405", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/mutate-pod", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", rr.Code)
		}
		out := decodeReview(t, rr)
		if out.Response.Allowed {
			t.Fatal("expected Allowed=false")
		}
	})

	t.Run("wrong Content-Type rejected fail-closed with 415", func(t *testing.T) {
		for _, ct := range []string{"", "text/plain", "application/yaml", "invalid;;;"} {
			req := httptest.NewRequest(http.MethodPost, "/mutate-pod", strings.NewReader(`{}`))
			if ct != "" {
				req.Header.Set("Content-Type", ct)
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnsupportedMediaType {
				t.Fatalf("Content-Type %q: expected 415, got %d", ct, rr.Code)
			}
			out := decodeReview(t, rr)
			if out.Response.Allowed {
				t.Fatalf("Content-Type %q: expected Allowed=false", ct)
			}
		}
	})

	t.Run("oversize body rejected fail-closed with 413", func(t *testing.T) {
		oversize := bytes.Repeat([]byte("a"), admission.MaxAdmissionBodyBytes+1)
		req := httptest.NewRequest(http.MethodPost, "/mutate-pod", bytes.NewReader(oversize))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413, got %d", rr.Code)
		}
		out := decodeReview(t, rr)
		if out.Response.Allowed {
			t.Fatal("expected Allowed=false for oversize body")
		}
	})

	t.Run("malformed, untyped, duplicate-key, or case-folded AdmissionReview rejected fail-closed with 400", func(t *testing.T) {
		deepReview := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"1","extra":` +
			strings.Repeat(`{"a":`, 70) + `1` + strings.Repeat(`}`, 70) + `}}`
		payloads := []string{
			``,
			`null`,
			`[]`,
			`{not-json`,
			`{"request":{"uid":"1"}}`,
			`{"apiVersion":"admission.k8s.io/v1","request":{"uid":"1"}}`,
			`{"kind":"AdmissionReview","request":{"uid":"1"}}`,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview"}`,
			`{"apiVersion":"admission.k8s.io/v1beta1","kind":"AdmissionReview","request":{"uid":"1"}}`,
			`{"apiVersion":"admission.k8s.io/v1","kind":"Pod","request":{"uid":"1"}}`,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"1"}}{}`,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"1"},"request":{"uid":"2"}}`,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"1"},"\u0072equest":{"uid":"2"}}`,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","Request":{"uid":"1"}}`,
			`{"APIVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"1"}}`,
			`{"apiVersion":"admission.k8s.io/v1","Kind":"AdmissionReview","request":{"uid":"1"}}`,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"\ud800"}}`,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"\udc00"}}`,
			"{\"apiVersion\":\"admission.k8s.io/v1\",\"kind\":\"AdmissionReview\",\"request\":{\"uid\":\"\xff\"}}",
			deepReview,
		}
		for _, p := range payloads {
			req := httptest.NewRequest(http.MethodPost, "/mutate-pod", strings.NewReader(p))
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("payload %q: expected 400, got %d (%s)", p, rr.Code, rr.Body.String())
			}
			out := decodeReview(t, rr)
			if out.Response.Allowed {
				t.Fatalf("payload %q: expected Allowed=false", p)
			}
		}
	})

	t.Run("panic in handler recovers fail-closed without leaking panic details", func(t *testing.T) {
		h := admission.NewHTTPHandler(panicHandler{}, discardLogger())
		review := admissionv1.AdmissionReview{
			TypeMeta: metav1.TypeMeta{APIVersion: admissionv1.SchemeGroupVersion.String(), Kind: "AdmissionReview"},
			Request:  &admissionv1.AdmissionRequest{UID: "uid-panic"},
		}
		body, _ := json.Marshal(review)
		req := httptest.NewRequest(http.MethodPost, "/mutate-pod", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()

		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", rr.Code)
		}
		if strings.Contains(rr.Body.String(), "secret-token-123") {
			t.Fatal("panic response must not leak panic details")
		}
		out := decodeReview(t, rr)
		if out.Response.Allowed || out.Response.UID != "uid-panic" {
			t.Fatalf("expected Allowed=false with UID uid-panic, got %+v", out.Response)
		}
	})

	t.Run("nil handler fails closed", func(t *testing.T) {
		h := admission.NewHTTPHandler(nil, nil)
		review := admissionv1.AdmissionReview{
			TypeMeta: metav1.TypeMeta{APIVersion: admissionv1.SchemeGroupVersion.String(), Kind: "AdmissionReview"},
			Request:  &admissionv1.AdmissionRequest{UID: "uid-nil"},
		}
		body, _ := json.Marshal(review)
		req := httptest.NewRequest(http.MethodPost, "/mutate-pod", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()

		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", rr.Code)
		}
		out := decodeReview(t, rr)
		if out.Response.Allowed {
			t.Fatal("expected Allowed=false for nil handler")
		}
	})

	t.Run("nil request body fails closed with 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/mutate-pod", nil)
		req.Body = nil
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rr.Code)
		}
		out := decodeReview(t, rr)
		if out.Response.Allowed {
			t.Fatal("expected Allowed=false for nil body")
		}
	})
}
