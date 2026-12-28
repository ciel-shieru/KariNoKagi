// Package admission implements KariNoKagi's Layer-1 and Layer-4 Pod mutating
// admission webhook (PLAN.md §§3.1, 3.4), enforcing fail-closed volume and
// mountPath collision detection, unconditional CSPRNG RFC 4122 UUIDv4 pod-id
// assignment, and split-trust projected ServiceAccount token injection.
package admission

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"regexp"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	cradmission "sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"karinokagi.jjgadgets.tech/internal/config"
)

var (
	// Compile-time check that PodMutator implements controller-runtime's admission.Handler.
	_ cradmission.Handler = (*PodMutator)(nil)

	// uuidV4Pattern mirrors the ValidatingAdmissionPolicy CEL regex in
	// deploy/base/validatingadmissionpolicy.yaml (RFC 4122 lowercase UUIDv4).
	uuidV4Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// PodMutator is a stateless, fail-closed MutatingAdmissionWebhook handler for
// v1/Pod CREATE operations.
type PodMutator struct {
	cfg     *config.Config
	logger  *slog.Logger
	uuidGen func() (string, error)
}

// NewPodMutator constructs a validated PodMutator. It fails closed if cfg is
// nil or lacks valid projected token settings.
func NewPodMutator(cfg *config.Config, logger *slog.Logger) (*PodMutator, error) {
	if cfg == nil {
		return nil, errors.New("admission config must not be nil")
	}
	if len(cfg.AllowedAudiences) == 0 || strings.TrimSpace(cfg.AllowedAudiences[0]) == "" {
		return nil, errors.New("admission config ALLOWED_AUDIENCES[0] must be non-empty")
	}
	if cfg.TokenExpirationSeconds < 600 || cfg.TokenExpirationSeconds > 3600 {
		return nil, fmt.Errorf("admission config TOKEN_EXPIRATION_SECONDS %d must be between 600 and 3600", cfg.TokenExpirationSeconds)
	}
	if cfg.TokenFileMode <= 0 || (cfg.TokenFileMode & ^int32(0o444)) != 0 || (cfg.TokenFileMode&0o400) == 0 {
		return nil, fmt.Errorf("admission config TOKEN_FILE_MODE %#o must be a read-only POSIX mode", cfg.TokenFileMode)
	}
	if logger == nil {
		logger = slog.Default()
	}

	return &PodMutator{
		cfg:     cfg,
		logger:  logger,
		uuidGen: generateUUIDv4,
	}, nil
}

// Handle implements sigs.k8s.io/controller-runtime/pkg/webhook/admission.Handler.
// Every error, ambiguity, or policy violation fails closed with Allowed=false.
func (m *PodMutator) Handle(ctx context.Context, req cradmission.Request) cradmission.Response {
	if m == nil || m.cfg == nil || len(m.cfg.AllowedAudiences) == 0 || strings.TrimSpace(m.cfg.AllowedAudiences[0]) == "" {
		return completeFailure(req.UID, http.StatusInternalServerError, "admission mutator is not initialized")
	}

	logger := m.logger
	if logger == nil {
		logger = slog.Default()
	}

	if err := validateAdmissionRequestMeta(req); err != nil {
		logger.WarnContext(ctx, "admission request rejected", "uid", string(req.UID), "reason", err.Error())
		return completeDenied(req.UID, err.Error())
	}

	rawDoc, err := decodeStrictJSONMap(req.Object.Raw)
	if err != nil {
		logger.WarnContext(ctx, "admission pod strict JSON validation failed", "uid", string(req.UID), "reason", err.Error())
		return completeFailure(req.UID, http.StatusBadRequest, fmt.Sprintf("invalid Pod JSON: %v", err))
	}
	if err := validatePodSchemaKeys(rawDoc); err != nil {
		logger.WarnContext(ctx, "admission pod schema key validation failed", "uid", string(req.UID), "reason", err.Error())
		return completeDenied(req.UID, fmt.Sprintf("invalid Pod JSON schema keys: %v", err))
	}

	var origPod corev1.Pod
	if err := json.Unmarshal(req.Object.Raw, &origPod); err != nil {
		logger.WarnContext(ctx, "admission pod decode failed", "uid", string(req.UID), "reason", err.Error())
		return completeFailure(req.UID, http.StatusBadRequest, fmt.Sprintf("invalid Pod JSON: %v", err))
	}

	if origPod.APIVersion != "" && origPod.APIVersion != "v1" {
		return completeDenied(req.UID, fmt.Sprintf("unsupported Pod apiVersion %q: expected v1", origPod.APIVersion))
	}
	if origPod.Kind != "" && origPod.Kind != "Pod" {
		return completeDenied(req.UID, fmt.Sprintf("unsupported payload kind %q: expected Pod", origPod.Kind))
	}

	enrolledKey := m.cfg.LabelKey(config.LabelEnrolledSuffix)
	if origPod.Labels == nil || origPod.Labels[enrolledKey] != "true" {
		msg := fmt.Sprintf("pod must carry label %s=true to invoke KariNoKagi admission webhook", enrolledKey)
		logger.WarnContext(ctx, "unenrolled pod rejected", "uid", string(req.UID), "namespace", req.Namespace, "pod", origPod.Name)
		return completeDenied(req.UID, msg)
	}

	if err := checkVolumeAndMountCollisions(&origPod); err != nil {
		logger.WarnContext(ctx, "pod admission collision rejected",
			"uid", string(req.UID),
			"namespace", req.Namespace,
			"pod", origPod.Name,
			"reason", err.Error(),
		)
		return completeDenied(req.UID, err.Error())
	}

	targetContainers, targetInitContainers, err := m.selectTargetContainers(&origPod)
	if err != nil {
		logger.WarnContext(ctx, "pod split-trust container selection rejected",
			"uid", string(req.UID),
			"namespace", req.Namespace,
			"pod", origPod.Name,
			"reason", err.Error(),
		)
		return completeDenied(req.UID, err.Error())
	}

	gen := m.uuidGen
	if gen == nil {
		gen = generateUUIDv4
	}
	podID, err := gen()
	if err != nil || !uuidV4Pattern.MatchString(podID) {
		logger.ErrorContext(ctx, "failed to generate CSPRNG pod-id", "uid", string(req.UID), "error", err)
		return completeFailure(req.UID, http.StatusInternalServerError, "failed to generate pod-id")
	}

	if err := m.applyMutationsToRawDoc(rawDoc, &origPod, podID, targetContainers, targetInitContainers); err != nil {
		logger.ErrorContext(ctx, "failed to mutate raw Pod document", "uid", string(req.UID), "error", err)
		return completeFailure(req.UID, http.StatusInternalServerError, "failed to construct Pod mutation")
	}

	mutatedRawJSON, err := json.Marshal(rawDoc)
	if err != nil {
		logger.ErrorContext(ctx, "failed to marshal mutated pod", "uid", string(req.UID), "error", err)
		return completeFailure(req.UID, http.StatusInternalServerError, "failed to marshal mutated pod")
	}

	// Compute RFC 6902 JSONPatch directly against req.Object.Raw so every
	// untouched field (including unknown fields inside containers/volumes)
	// survives intact and no roundtrip discrepancies can occur.
	resp := cradmission.PatchResponseFromRaw(req.Object.Raw, mutatedRawJSON)
	if !resp.Allowed {
		return completeFailure(req.UID, http.StatusInternalServerError, "failed to construct JSONPatch")
	}
	if err := resp.Complete(req); err != nil {
		logger.ErrorContext(ctx, "failed to complete admission response", "uid", string(req.UID), "error", err)
		return completeFailure(req.UID, http.StatusInternalServerError, "failed to finalize admission response")
	}
	return resp
}

func (m *PodMutator) applyMutationsToRawDoc(
	rawDoc map[string]any,
	origPod *corev1.Pod,
	podID string,
	targetContainers map[string]struct{},
	targetInitContainers map[string]struct{},
) error {
	metaMap, ok := rawDoc["metadata"].(map[string]any)
	if !ok {
		return errors.New("pod metadata must be a JSON object")
	}
	labelsMap, ok := metaMap["labels"].(map[string]any)
	if !ok || labelsMap == nil {
		labelsMap = make(map[string]any, 2)
		metaMap["labels"] = labelsMap
	}
	// Layer 1: unconditionally overwrite pod-id with a fresh CSPRNG RFC 4122 lowercase UUIDv4.
	labelsMap[m.cfg.LabelKey(config.LabelPodIDSuffix)] = podID

	specMap, ok := rawDoc["spec"].(map[string]any)
	if !ok {
		return errors.New("pod spec must be a JSON object")
	}

	// Layer 4: inject projected ServiceAccountToken volume.
	tokenVolume := m.buildTokenVolume()
	switch existingVols := specMap["volumes"].(type) {
	case nil:
		specMap["volumes"] = []any{tokenVolume}
	case []any:
		specMap["volumes"] = append(existingVols, tokenVolume)
	default:
		return errors.New("pod spec.volumes must be a JSON array")
	}

	tokenMount := corev1.VolumeMount{
		Name:      config.TokenVolumeName,
		MountPath: config.TokenMountPath,
		ReadOnly:  true,
	}

	if err := appendMountToSelectedRawContainers(specMap, "containers", origPod.Spec.Containers, targetContainers, tokenMount); err != nil {
		return err
	}
	if len(targetInitContainers) > 0 {
		if err := appendMountToSelectedRawContainers(specMap, "initContainers", origPod.Spec.InitContainers, targetInitContainers, tokenMount); err != nil {
			return err
		}
	}
	return nil
}

func appendMountToSelectedRawContainers(
	specMap map[string]any,
	field string,
	typedContainers []corev1.Container,
	selected map[string]struct{},
	mount corev1.VolumeMount,
) error {
	rawSlice, ok := specMap[field].([]any)
	if !ok || len(rawSlice) != len(typedContainers) {
		return fmt.Errorf("pod spec.%s does not match decoded container count", field)
	}
	for i := range typedContainers {
		if _, want := selected[typedContainers[i].Name]; !want {
			continue
		}
		cMap, ok := rawSlice[i].(map[string]any)
		if !ok {
			return fmt.Errorf("pod spec.%s[%d] must be a JSON object", field, i)
		}
		switch existingMounts := cMap["volumeMounts"].(type) {
		case nil:
			cMap["volumeMounts"] = []any{mount}
		case []any:
			cMap["volumeMounts"] = append(existingMounts, mount)
		default:
			return fmt.Errorf("pod spec.%s[%d].volumeMounts must be a JSON array", field, i)
		}
	}
	return nil
}

func validateAdmissionRequestMeta(req cradmission.Request) error {
	if req.Operation != admissionv1.Create {
		return fmt.Errorf("unsupported admission operation %q: only CREATE is allowed", req.Operation)
	}
	if req.SubResource != "" {
		return fmt.Errorf("subresource %q is not supported by Pod mutator", req.SubResource)
	}
	if req.Kind.Group != "" || req.Kind.Version != "v1" || req.Kind.Kind != "Pod" {
		return fmt.Errorf("unsupported admission kind %s/%s %s: expected v1 Pod", req.Kind.Group, req.Kind.Version, req.Kind.Kind)
	}
	if req.Resource != (metav1.GroupVersionResource{}) {
		if req.Resource.Group != "" || req.Resource.Version != "v1" || req.Resource.Resource != "pods" {
			return fmt.Errorf("unsupported admission resource %s/%s %s: expected v1 pods", req.Resource.Group, req.Resource.Version, req.Resource.Resource)
		}
	}
	if len(req.Object.Raw) == 0 {
		return errors.New("admission request object payload is empty")
	}
	return nil
}

func checkVolumeAndMountCollisions(pod *corev1.Pod) error {
	for _, vol := range pod.Spec.Volumes {
		if vol.Name == config.TokenVolumeName {
			return fmt.Errorf("volume name %q is reserved by KariNoKagi", config.TokenVolumeName)
		}
	}

	checkContainerAttachments := func(kind, containerName string, mounts []corev1.VolumeMount, devices []corev1.VolumeDevice) error {
		for _, vm := range mounts {
			if vm.Name == config.TokenVolumeName {
				return fmt.Errorf("%s %q already references reserved volume %q", kind, containerName, config.TokenVolumeName)
			}
			if err := validateContainerPath(kind, containerName, "volumeMount", vm.MountPath, config.TokenMountPath); err != nil {
				return err
			}
		}
		for _, vd := range devices {
			if vd.Name == config.TokenVolumeName {
				return fmt.Errorf("%s %q volumeDevice already references reserved volume %q", kind, containerName, config.TokenVolumeName)
			}
			if err := validateContainerPath(kind, containerName, "volumeDevice", vd.DevicePath, config.TokenMountPath); err != nil {
				return err
			}
		}
		return nil
	}

	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		if err := checkContainerAttachments("container", c.Name, c.VolumeMounts, c.VolumeDevices); err != nil {
			return err
		}
	}
	for i := range pod.Spec.InitContainers {
		c := &pod.Spec.InitContainers[i]
		if err := checkContainerAttachments("initContainer", c.Name, c.VolumeMounts, c.VolumeDevices); err != nil {
			return err
		}
	}
	for i := range pod.Spec.EphemeralContainers {
		c := &pod.Spec.EphemeralContainers[i]
		if err := checkContainerAttachments("ephemeralContainer", c.Name, c.VolumeMounts, c.VolumeDevices); err != nil {
			return err
		}
	}
	return nil
}

func validateContainerPath(kind, containerName, field, rawPath, tokenMountPath string) error {
	if pathsCollide(rawPath, tokenMountPath) {
		return fmt.Errorf("%s %q %s path %q is invalid or collides with reserved path %q", kind, containerName, field, rawPath, tokenMountPath)
	}
	return nil
}

// pathsCollide fails closed on any empty, relative, whitespace-padded, or
// control-character-containing path, as well as any cleaned path that equals,
// is a parent/ancestor of, or is a child/descendant of tokenMountPath.
func pathsCollide(rawPath, tokenMountPath string) bool {
	if rawPath == "" || strings.TrimSpace(rawPath) != rawPath || !strings.HasPrefix(rawPath, "/") {
		return true
	}
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] < 0x20 || rawPath[i] == 0x7f {
			return true
		}
	}
	cleanTarget := path.Clean(tokenMountPath)
	cleanMount := path.Clean(rawPath)
	return isSameOrAncestor(cleanMount, cleanTarget) || isSameOrAncestor(cleanTarget, cleanMount)
}

func isSameOrAncestor(parent, child string) bool {
	if parent == child {
		return true
	}
	if parent == "/" {
		return strings.HasPrefix(child, "/")
	}
	return strings.HasPrefix(child, parent+"/")
}

func (m *PodMutator) selectTargetContainers(pod *corev1.Pod) (map[string]struct{}, map[string]struct{}, error) {
	if len(pod.Spec.Containers) == 0 {
		return nil, nil, errors.New("pod spec must define at least one container")
	}

	validContainers, err := buildContainerNameSet("container", pod.Spec.Containers)
	if err != nil {
		return nil, nil, err
	}
	validInitContainers, err := buildContainerNameSet("initContainer", pod.Spec.InitContainers)
	if err != nil {
		return nil, nil, err
	}

	containersAnnKey := m.cfg.AnnotationKey(config.AnnotationContainersSuffix)
	rawContainers, hasContainersAnn := pod.Annotations[containersAnnKey]

	var selectedContainers map[string]struct{}
	if len(pod.Spec.Containers) == 1 && !hasContainersAnn {
		selectedContainers = map[string]struct{}{
			pod.Spec.Containers[0].Name: {},
		}
	} else {
		if !hasContainersAnn {
			return nil, nil, fmt.Errorf("multi-container pods require explicit annotation %s", containersAnnKey)
		}
		selectedContainers, err = parseContainerListAnnotation(containersAnnKey, rawContainers, validContainers)
		if err != nil {
			return nil, nil, err
		}
	}

	initContainersAnnKey := m.cfg.AnnotationKey(config.AnnotationInitContainersSuffix)
	var selectedInitContainers map[string]struct{}
	if rawInit, hasInitAnn := pod.Annotations[initContainersAnnKey]; hasInitAnn {
		selectedInitContainers, err = parseContainerListAnnotation(initContainersAnnKey, rawInit, validInitContainers)
		if err != nil {
			return nil, nil, err
		}
	}

	return selectedContainers, selectedInitContainers, nil
}

func buildContainerNameSet(kind string, containers []corev1.Container) (map[string]struct{}, error) {
	names := make(map[string]struct{}, len(containers))
	for _, c := range containers {
		if strings.TrimSpace(c.Name) == "" {
			return nil, fmt.Errorf("%s name must not be empty", kind)
		}
		if _, dup := names[c.Name]; dup {
			return nil, fmt.Errorf("duplicate %s name %q", kind, c.Name)
		}
		names[c.Name] = struct{}{}
	}
	return names, nil
}

func parseContainerListAnnotation(annKey, raw string, valid map[string]struct{}) (map[string]struct{}, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("annotation %s must be a non-empty comma-separated list of container names", annKey)
	}
	parts := strings.Split(raw, ",")
	selected := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if name == "" {
			return nil, fmt.Errorf("annotation %s contains an empty container entry", annKey)
		}
		if _, dup := selected[name]; dup {
			return nil, fmt.Errorf("annotation %s contains duplicate container %q", annKey, name)
		}
		if _, exists := valid[name]; !exists {
			return nil, fmt.Errorf("annotation %s references unknown container %q", annKey, name)
		}
		selected[name] = struct{}{}
	}
	return selected, nil
}

func (m *PodMutator) buildTokenVolume() corev1.Volume {
	defaultMode := m.cfg.TokenFileMode
	expSeconds := m.cfg.TokenExpirationSeconds
	audience := strings.TrimSpace(m.cfg.AllowedAudiences[0])
	return corev1.Volume{
		Name: config.TokenVolumeName,
		VolumeSource: corev1.VolumeSource{
			Projected: &corev1.ProjectedVolumeSource{
				DefaultMode: &defaultMode,
				Sources: []corev1.VolumeProjection{
					{
						ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
							Audience:          audience,
							ExpirationSeconds: &expSeconds,
							Path:              config.TokenFileName,
						},
					},
				},
			},
		},
	}
}

func generateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("read CSPRNG bytes: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // RFC 4122 version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant 10xx
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func completeDenied(uid types.UID, msg string) cradmission.Response {
	resp := cradmission.Denied(msg)
	resp.UID = uid
	return resp
}

func completeFailure(uid types.UID, code int32, msg string) cradmission.Response {
	resp := cradmission.Errored(code, errors.New(msg))
	resp.UID = uid
	return resp
}
