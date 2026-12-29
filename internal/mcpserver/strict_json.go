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

func parseStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := readStrictJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing JSON content")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("arguments must be a JSON object")
	}
	return obj, nil
}

func readStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if depth+1 > maxJSONDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds maximum %d", maxJSONDepth)
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("expected string key in JSON object")
			}
			if _, dup := obj[key]; dup {
				return nil, errors.New("duplicate JSON key")
			}
			val, err := readStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endTok != json.Delim('}') {
			return nil, errors.New("expected closing brace in JSON object")
		}
		return obj, nil

	case '[':
		arr := make([]any, 0)
		for dec.More() {
			val, err := readStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endTok != json.Delim(']') {
			return nil, errors.New("expected closing bracket in JSON array")
		}
		return arr, nil

	default:
		return nil, errors.New("unexpected JSON delimiter")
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
