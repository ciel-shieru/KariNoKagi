package admission

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	cradmission "sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"karinokagi.jjgadgets.tech/internal/config"
)

func TestPodMutatorUUIDGeneratorFailClose(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.AuthorizedSubjectsRaw = []string{"agents:default"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	pod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "p",
			Labels: map[string]string{
				cfg.LabelKey(config.LabelEnrolledSuffix): "true",
			},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "busybox"}},
		},
	}
	raw, err := json.Marshal(pod)
	if err != nil {
		t.Fatalf("marshal pod: %v", err)
	}
	req := cradmission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			UID:       "uid-uuid-fail",
			Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
			Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
			Operation: admissionv1.Create,
			Object:    runtime.RawExtension{Raw: raw},
		},
	}

	t.Run("CSPRNG error fails closed", func(t *testing.T) {
		m, err := NewPodMutator(cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("NewPodMutator: %v", err)
		}
		m.uuidGen = func() (string, error) {
			return "", errors.New("entropy unavailable")
		}
		resp := m.Handle(context.Background(), req)
		if resp.Allowed {
			t.Fatal("expected Allowed=false when CSPRNG fails")
		}
	})

	t.Run("non-UUIDv4 generator output fails closed", func(t *testing.T) {
		m, err := NewPodMutator(cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("NewPodMutator: %v", err)
		}
		m.uuidGen = func() (string, error) {
			return "NOT-A-VALID-UUID", nil
		}
		resp := m.Handle(context.Background(), req)
		if resp.Allowed {
			t.Fatal("expected Allowed=false when generated UUID fails RFC 4122 v4 check")
		}
	})
}

func TestPathsCollideEdgeCases(t *testing.T) {
	for _, p := range []string{
		"/var/run/secrets/karinokagi\x00",
		" /var/run/secrets/karinokagi ",
		" /data",
		"/data ",
		"karinokagi",
		"tmp/foo",
		"/data\n",
		"/data\r",
		"/data\t",
		"/data\x7f",
	} {
		if !pathsCollide(p, config.TokenMountPath) {
			t.Fatalf("expected path %q to fail closed as invalid/collision", p)
		}
	}
	if pathsCollide("/var/run/secrets/kubernetes.io/serviceaccount", config.TokenMountPath) {
		t.Fatal("expected sibling Kubernetes SA mount path to be allowed")
	}
}
