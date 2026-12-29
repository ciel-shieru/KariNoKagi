package mcpserver

import (
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
)

const (
	batchingGuidance = "You may batch multiple destinations and ports in a single request to reduce operator review fatigue, " +
		"but batched requests are approved or denied atomically; if a grouped request is denied because one target is disallowed, " +
		"retry with individual requests for only the needed targets."

	attestationIDDescription = "Reserved optional field populated by PreToolUse harness hooks supporting input rewriting."
)

func buildRequestNetworkAccessTool(cfg *config.Config) *mcp.Tool {
	maxTTL := cfg.MaxGrantTTL.String()
	mode := string(cfg.ValidityMode)

	description := fmt.Sprintf(
		"Request temporary just-in-time Kubernetes L3/L4 egress network access for this pod. "+
			"Active VALIDITY_MODE: %s. Server MAX_GRANT_TTL: %s (DEFAULT_GRANT_TTL: %s). %s",
		mode,
		maxTTL,
		cfg.DefaultGrantTTL.String(),
		batchingGuidance,
	)

	durationDesc := fmt.Sprintf(
		"Optional Go duration string (e.g. '10m', '30m'). Clamped to server MAX_GRANT_TTL (%s). Active VALIDITY_MODE: %s.",
		maxTTL,
		mode,
	)

	inputSchema := map[string]any{
		"type":                 "object",
		"required":             []string{"justification", "destination", "ports"},
		"additionalProperties": false,
		"properties": map[string]any{
			"justification": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   2000,
				"description": "Clear explanation of why this specific network access is required for the current task.",
			},
			"duration": map[string]any{
				"type":        "string",
				"description": durationDesc,
			},
			"destination": map[string]any{
				"type":                 "object",
				"description":          "L3 destination. Specify exactly ONE child key: 'fqdn', 'cidr', or 'pod'.",
				"minProperties":        1,
				"maxProperties":        1,
				"additionalProperties": false,
				"properties": map[string]any{
					"fqdn": map[string]any{
						"type":                 "object",
						"required":             []string{"hostnames"},
						"additionalProperties": false,
						"properties": map[string]any{
							"hostnames": map[string]any{
								"type":     "array",
								"minItems": 1,
								"maxItems": 32,
								"items":    map[string]any{"type": "string"},
							},
						},
					},
					"cidr": map[string]any{
						"type":                 "object",
						"required":             []string{"prefixes"},
						"additionalProperties": false,
						"properties": map[string]any{
							"prefixes": map[string]any{
								"type":     "array",
								"minItems": 1,
								"maxItems": 32,
								"items":    map[string]any{"type": "string"},
							},
						},
					},
					"pod": map[string]any{
						"type":                 "object",
						"required":             []string{"targets"},
						"additionalProperties": false,
						"properties": map[string]any{
							"targets": map[string]any{
								"type":     "array",
								"minItems": 1,
								"maxItems": 16,
								"items": map[string]any{
									"type":                 "object",
									"required":             []string{"podSelector", "namespaceSelector"},
									"additionalProperties": false,
									"properties": map[string]any{
										"podSelector":       map[string]any{"type": "object"},
										"namespaceSelector": map[string]any{"type": "object"},
									},
								},
							},
						},
					},
				},
			},
			"ports": map[string]any{
				"type":     "array",
				"minItems": 1,
				"maxItems": 16,
				"items": map[string]any{
					"type":                 "object",
					"required":             []string{"port", "protocol"},
					"additionalProperties": false,
					"properties": map[string]any{
						"port":     map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
						"protocol": map[string]any{"type": "string", "enum": []string{"TCP", "UDP"}},
					},
				},
			},
			attest.AttestationIDField: map[string]any{
				"type":        "string",
				"description": attestationIDDescription,
			},
		},
	}

	return &mcp.Tool{
		Name:        attest.ToolRequestNetworkAccess,
		Description: description,
		InputSchema: inputSchema,
	}
}

func buildListActiveTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        attest.ToolListActiveNetworkAccess,
		Description: "List all currently active and enforced network access grants scoped strictly to the calling pod.",
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				attest.AttestationIDField: map[string]any{
					"type":        "string",
					"description": attestationIDDescription,
				},
			},
		},
	}
}

func buildListDeniedTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        attest.ToolListDeniedNetworkAccess,
		Description: "List recently denied network access requests for the calling pod within the configured audit retention window.",
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"limit": map[string]any{
					"type":        "integer",
					"minimum":     1,
					"maximum":     MaxListLimit,
					"description": fmt.Sprintf("Maximum number of denied requests to return (1-%d, default %d).", MaxListLimit, DefaultListLimit),
				},
				attest.AttestationIDField: map[string]any{
					"type":        "string",
					"description": attestationIDDescription,
				},
			},
		},
	}
}

func buildListExpiredTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        attest.ToolListExpiredNetworkAccess,
		Description: "List recently expired or revoked network access grants for the calling pod within the configured audit retention window.",
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"limit": map[string]any{
					"type":        "integer",
					"minimum":     1,
					"maximum":     MaxListLimit,
					"description": fmt.Sprintf("Maximum number of expired or revoked grants to return (1-%d, default %d).", MaxListLimit, DefaultListLimit),
				},
				attest.AttestationIDField: map[string]any{
					"type":        "string",
					"description": attestationIDDescription,
				},
			},
		},
	}
}

func buildRevokeTool() *mcp.Tool {
	return &mcp.Tool{
		Name:        attest.ToolRevokeNetworkAccess,
		Description: "Immediately revoke an active network access grant owned by the calling pod and wait for policy deletion confirmation.",
		InputSchema: map[string]any{
			"type":                 "object",
			"required":             []string{"request_id"},
			"additionalProperties": false,
			"properties": map[string]any{
				"request_id": map[string]any{
					"type":        "string",
					"minLength":   1,
					"description": "The request_id (NetworkAccessRequest name) to revoke.",
				},
				attest.AttestationIDField: map[string]any{
					"type":        "string",
					"description": attestationIDDescription,
				},
			},
		},
	}
}
