package admission

import (
	"errors"
	"fmt"
	"strings"

	"karinokagi.jjgadgets.tech/internal/jsonstrict"
)

const maxJSONDepth = 64

var admissionJSONLimits = jsonstrict.Limits{
	MaxBytes:        MaxAdmissionBodyBytes,
	MaxDepth:        maxJSONDepth,
	PreserveNumbers: true,
}

var (
	admissionReviewCanonicalKeys = []string{
		"apiVersion", "kind", "request", "response",
	}
	admissionRequestCanonicalKeys = []string{
		"uid", "kind", "resource", "subResource",
		"requestKind", "requestResource", "requestSubResource",
		"name", "namespace", "operation", "userInfo",
		"object", "oldObject", "dryRun", "options",
	}
	gvkGVRCanonicalKeys = []string{
		"group", "version", "kind", "resource",
	}
	podRootCanonicalKeys = []string{
		"apiVersion", "kind", "metadata", "spec", "status",
	}
	objectMetaCanonicalKeys = []string{
		"name", "generateName", "namespace", "uid", "resourceVersion",
		"generation", "creationTimestamp", "deletionTimestamp",
		"labels", "annotations", "ownerReferences", "finalizers", "managedFields",
	}
	podSpecCanonicalKeys = []string{
		"volumes", "initContainers", "containers", "ephemeralContainers",
		"serviceAccountName", "serviceAccount", "automountServiceAccountToken",
		"securityContext", "hostNetwork", "hostPID", "hostIPC",
		"nodeName", "restartPolicy", "dnsPolicy", "imagePullSecrets",
	}
	volumeCanonicalKeys = []string{
		"name", "projected", "emptyDir", "hostPath", "secret",
		"configMap", "persistentVolumeClaim", "downwardAPI", "csi",
	}
	containerCanonicalKeys = []string{
		"name", "image", "command", "args", "workingDir",
		"ports", "envFrom", "env", "resources",
		"volumeMounts", "volumeDevices", "securityContext",
		"imagePullPolicy", "lifecycle", "stdin", "tty",
	}
	volumeMountCanonicalKeys = []string{
		"name", "readOnly", "recursiveReadOnly", "mountPath",
		"subPath", "mountPropagation", "subPathExpr",
	}
	volumeDeviceCanonicalKeys = []string{
		"name", "devicePath",
	}
)

// decodeStrictJSONMap delegates to the shared internal/jsonstrict parser (ADR
// 0019), validating size <= MaxAdmissionBodyBytes, valid UTF-8, absence of
// unpaired UTF-16 surrogate escapes, single root JSON object, nesting depth
// <= maxJSONDepth, zero duplicate exact keys (post-\u-unescape) at any nesting
// level, and zero trailing tokens, while preserving exact finite JSON numbers
// as json.Number for RFC 6902 JSONPatch diffing. All errors are static
// sentinels that never reflect untrusted input.
func decodeStrictJSONMap(raw []byte) (map[string]any, error) {
	return jsonstrict.ParseObject(raw, admissionJSONLimits)
}

// validateStrictStructObject prevents Go encoding/json case-insensitive struct
// field smuggling by rejecting (a) any key that folds equal to a canonical
// schema key with non-canonical casing, and (b) any two keys in the same
// structural object that collide under Unicode case folding.
func validateStrictStructObject(obj map[string]any, objectPath string, canonicalKeys []string) error {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		for _, canon := range canonicalKeys {
			if strings.EqualFold(k, canon) && k != canon {
				return fmt.Errorf("%s contains non-canonical case-folded field %q (expected %q)", objectPath, k, canon)
			}
		}
		for _, prev := range keys {
			if strings.EqualFold(k, prev) {
				return fmt.Errorf("%s contains case-colliding fields %q and %q", objectPath, prev, k)
			}
		}
		keys = append(keys, k)
	}
	return nil
}

func validateAdmissionReviewSchemaKeys(doc map[string]any) error {
	if err := validateStrictStructObject(doc, "AdmissionReview", admissionReviewCanonicalKeys); err != nil {
		return err
	}
	rawReq, exists := doc["request"]
	if !exists || rawReq == nil {
		return nil
	}
	reqObj, ok := rawReq.(map[string]any)
	if !ok {
		return errors.New("admission review request must be a JSON object")
	}
	if err := validateStrictStructObject(reqObj, "AdmissionReview.request", admissionRequestCanonicalKeys); err != nil {
		return err
	}
	for _, field := range []string{"kind", "resource", "requestKind", "requestResource"} {
		v, ok := reqObj[field]
		if !ok || v == nil {
			continue
		}
		sub, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("admission review request.%s must be a JSON object", field)
		}
		if err := validateStrictStructObject(sub, "AdmissionReview.request."+field, gvkGVRCanonicalKeys); err != nil {
			return err
		}
	}
	return nil
}

func validatePodSchemaKeys(doc map[string]any) error {
	if err := validateStrictStructObject(doc, "Pod", podRootCanonicalKeys); err != nil {
		return err
	}
	if rawMeta, exists := doc["metadata"]; exists && rawMeta != nil {
		metaObj, ok := rawMeta.(map[string]any)
		if !ok {
			return errors.New("pod metadata must be a JSON object")
		}
		if err := validateStrictStructObject(metaObj, "Pod.metadata", objectMetaCanonicalKeys); err != nil {
			return err
		}
		// metadata.labels and metadata.annotations are free-form user maps;
		// exact duplicates were already rejected by decodeStrictJSONMap.
	}

	rawSpec, exists := doc["spec"]
	if !exists || rawSpec == nil {
		return nil
	}
	specObj, ok := rawSpec.(map[string]any)
	if !ok {
		return errors.New("pod spec must be a JSON object")
	}
	if err := validateStrictStructObject(specObj, "Pod.spec", podSpecCanonicalKeys); err != nil {
		return err
	}

	if err := validateObjectArrayField(specObj, "volumes", "Pod.spec.volumes", volumeCanonicalKeys, nil); err != nil {
		return err
	}
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		if err := validateObjectArrayField(specObj, field, "Pod.spec."+field, containerCanonicalKeys, validateContainerSubFields); err != nil {
			return err
		}
	}
	return nil
}

func validateContainerSubFields(item map[string]any, itemPath string) error {
	if err := validateObjectArrayField(item, "volumeMounts", itemPath+".volumeMounts", volumeMountCanonicalKeys, nil); err != nil {
		return err
	}
	return validateObjectArrayField(item, "volumeDevices", itemPath+".volumeDevices", volumeDeviceCanonicalKeys, nil)
}

func validateObjectArrayField(
	parent map[string]any,
	field string,
	fieldPath string,
	canonicalKeys []string,
	extra func(item map[string]any, itemPath string) error,
) error {
	raw, exists := parent[field]
	if !exists || raw == nil {
		return nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return fmt.Errorf("%s must be a JSON array", fieldPath)
	}
	for i, elem := range arr {
		itemPath := fmt.Sprintf("%s[%d]", fieldPath, i)
		item, ok := elem.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be a JSON object", itemPath)
		}
		if err := validateStrictStructObject(item, itemPath, canonicalKeys); err != nil {
			return err
		}
		if extra != nil {
			if err := extra(item, itemPath); err != nil {
				return err
			}
		}
	}
	return nil
}
