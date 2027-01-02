package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"unicode/utf8"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/jsonstrict"
)

const maxJSONDepth = 64

var (
	requestNetworkAccessAllowedKeys = []string{
		"justification",
		"duration",
		"destination",
		"ports",
		attest.AttestationIDField,
	}
	destinationAllowedKeys = []string{"fqdn", "cidr", "pod"}
	fqdnAllowedKeys        = []string{"hostnames"}
	cidrAllowedKeys        = []string{"prefixes"}
	podAllowedKeys         = []string{"targets"}
	podTargetAllowedKeys   = []string{"podSelector", "namespaceSelector"}
	selectorAllowedKeys    = []string{"matchLabels", "matchExpressions"}
	matchExprAllowedKeys   = []string{"key", "operator", "values"}
	portAllowedKeys        = []string{"port", "protocol"}

	listActiveAllowedKeys  = []string{attest.AttestationIDField}
	listBoundedAllowedKeys = []string{"limit", attest.AttestationIDField}
	revokeAllowedKeys      = []string{"request_id", attest.AttestationIDField}
	lifecycleAllowedKeys   = []string{"session_id"}
)

// decodeStrictJSONObject parses raw as a single strict UTF-8 JSON object with
// bounded nesting, zero duplicate exact keys in any nested object, zero
// trailing tokens, exact case-sensitive structural key allowlisting via
// validateKeys, and strict decoding into T.
func decodeStrictJSONObject[T any](raw []byte, allowEmpty bool, validateKeys func(map[string]any) error) (T, error) {
	var zero T
	if !utf8.Valid(raw) {
		return zero, errors.New("JSON payload contains invalid UTF-8")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if allowEmpty {
			return zero, nil
		}
		return zero, errors.New("empty JSON arguments")
	}
	if trimmed[0] != '{' {
		return zero, errors.New("arguments must be a JSON object")
	}

	rootObj, err := parseStrictJSONObject(trimmed)
	if err != nil {
		return zero, err
	}
	if validateKeys != nil {
		if err := validateKeys(rootObj); err != nil {
			return zero, err
		}
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var out T
	if err := dec.Decode(&out); err != nil {
		return zero, err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return zero, errors.New("unexpected trailing JSON content")
	}
	return out, nil
}

// strictJSONLimits bounds the structural parse of MCP tool arguments and
// lifecycle payloads. Raw size is already bounded at the HTTP ingress
// (MaxMCPBodyBytes / MaxLifecycleBodyBytes) and nesting is capped at
// maxJSONDepth; the remaining dimensions stay unbounded so the accepted
// argument syntax is exactly the pre-shared-parser behaviour (PLAN.md §2.5
// requires one identical JSON semantics across every KariNoKagi boundary).
var strictJSONLimits = jsonstrict.Limits{MaxDepth: maxJSONDepth}

// parseStrictJSONObject delegates the structural parse to the shared
// internal/jsonstrict parser (single value, no trailing data, duplicate-free
// exact keys at every nesting level, bounded depth) and maps the static
// sentinels onto this package's historical error strings.
func parseStrictJSONObject(raw []byte) (map[string]any, error) {
	obj, err := jsonstrict.ParseObject(raw, strictJSONLimits)
	if err != nil {
		return nil, mapStrictJSONError(err)
	}
	return obj, nil
}

// mapStrictJSONError maps jsonstrict sentinels to static error strings; it
// never embeds untrusted keys, values or characters (standard library syntax
// errors, which can quote offending input, are already collapsed into
// ErrMalformedJSON by jsonstrict).
func mapStrictJSONError(err error) error {
	switch {
	case errors.Is(err, jsonstrict.ErrInvalidUTF8):
		return errors.New("JSON payload contains invalid UTF-8")
	case errors.Is(err, jsonstrict.ErrDuplicateKey):
		return errors.New("duplicate JSON key")
	case errors.Is(err, jsonstrict.ErrTrailingData):
		return errors.New("unexpected trailing JSON content")
	case errors.Is(err, jsonstrict.ErrDepthExceeded):
		return fmt.Errorf("JSON nesting depth exceeds maximum %d", maxJSONDepth)
	case errors.Is(err, jsonstrict.ErrNotObject):
		return errors.New("arguments must be a JSON object")
	default:
		return errors.New("invalid JSON arguments")
	}
}

// validateAllowedExactKeys enforces exact case-sensitive key membership on a
// structural JSON object, defeating Go encoding/json case-folding smuggling.
func validateAllowedExactKeys(obj map[string]any, allowed []string) error {
	for k := range obj {
		if !slices.Contains(allowed, k) {
			return errors.New("unexpected or non-canonical JSON field")
		}
	}
	return nil
}

func validateExactKeysFunc(allowed []string) func(map[string]any) error {
	return func(obj map[string]any) error {
		return validateAllowedExactKeys(obj, allowed)
	}
}

func validateRequestNetworkAccessKeys(root map[string]any) error {
	if err := validateAllowedExactKeys(root, requestNetworkAccessAllowedKeys); err != nil {
		return err
	}
	if rawDest, ok := root["destination"]; ok && rawDest != nil {
		destObj, isObj := rawDest.(map[string]any)
		if !isObj {
			return errors.New("destination must be a JSON object")
		}
		if err := validateAllowedExactKeys(destObj, destinationAllowedKeys); err != nil {
			return err
		}
		if rawFQDN, ok := destObj["fqdn"]; ok && rawFQDN != nil {
			fqdnObj, isObj := rawFQDN.(map[string]any)
			if !isObj {
				return errors.New("destination.fqdn must be a JSON object")
			}
			if err := validateAllowedExactKeys(fqdnObj, fqdnAllowedKeys); err != nil {
				return err
			}
		}
		if rawCIDR, ok := destObj["cidr"]; ok && rawCIDR != nil {
			cidrObj, isObj := rawCIDR.(map[string]any)
			if !isObj {
				return errors.New("destination.cidr must be a JSON object")
			}
			if err := validateAllowedExactKeys(cidrObj, cidrAllowedKeys); err != nil {
				return err
			}
		}
		if rawPod, ok := destObj["pod"]; ok && rawPod != nil {
			podObj, isObj := rawPod.(map[string]any)
			if !isObj {
				return errors.New("destination.pod must be a JSON object")
			}
			if err := validateAllowedExactKeys(podObj, podAllowedKeys); err != nil {
				return err
			}
			if rawTargets, ok := podObj["targets"]; ok && rawTargets != nil {
				targets, isArr := rawTargets.([]any)
				if !isArr {
					return errors.New("destination.pod.targets must be a JSON array")
				}
				for _, elem := range targets {
					targetObj, isObj := elem.(map[string]any)
					if !isObj {
						return errors.New("destination.pod.targets item must be a JSON object")
					}
					if err := validateAllowedExactKeys(targetObj, podTargetAllowedKeys); err != nil {
						return err
					}
					for _, selKey := range podTargetAllowedKeys {
						if err := validateLabelSelectorKeys(targetObj[selKey]); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	if rawPorts, ok := root["ports"]; ok && rawPorts != nil {
		ports, isArr := rawPorts.([]any)
		if !isArr {
			return errors.New("ports must be a JSON array")
		}
		for _, elem := range ports {
			portObj, isObj := elem.(map[string]any)
			if !isObj {
				return errors.New("ports item must be a JSON object")
			}
			if err := validateAllowedExactKeys(portObj, portAllowedKeys); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateLabelSelectorKeys(raw any) error {
	if raw == nil {
		return nil
	}
	selObj, isObj := raw.(map[string]any)
	if !isObj {
		return errors.New("label selector must be a JSON object")
	}
	if err := validateAllowedExactKeys(selObj, selectorAllowedKeys); err != nil {
		return err
	}
	// matchLabels is a free-form user map; exact duplicate keys were already
	// rejected by parseStrictJSONObject.
	if rawExprs, ok := selObj["matchExpressions"]; ok && rawExprs != nil {
		exprs, isArr := rawExprs.([]any)
		if !isArr {
			return errors.New("matchExpressions must be a JSON array")
		}
		for _, elem := range exprs {
			exprObj, isObj := elem.(map[string]any)
			if !isObj {
				return errors.New("matchExpressions item must be a JSON object")
			}
			if err := validateAllowedExactKeys(exprObj, matchExprAllowedKeys); err != nil {
				return err
			}
		}
	}
	return nil
}
