package zerotrust.mcp

import rego.v1

# Primary decision entrypoint compiled to policies/mcp_gateway.wasm:
#   opa build -t wasm -e zerotrust/mcp/decision policies/mcp_gateway.rego
decision := {
	"allow": count(violations) == 0,
	"http_status": http_status,
	"outcome_code": outcome_code,
	"violations": sort([v | some v in violations]),
}

# Collect all policy violations across RBAC, OBO, schema pinning, intent, velocity, and DLP.
violations contains "UNREGISTERED_MCP_SERVER" if {
	input.tool.registeredServer == false
}

violations contains "RAW_OR_PERSONAL_TOKEN_REJECTED" if {
	input.policies.blockPersonalPat == true
	input.auth.tokenType == "STATIC_PAT"
}

violations contains "INVALID_OBO_TOKEN" if {
	input.auth.tokenType == "OBO_JWT"
	input.auth.verified == false
}

violations contains "INSUFFICIENT_OBO_SCOPE" if {
	input.auth.tokenType == "OBO_JWT"
	input.auth.verified == true
	not has_required_scope
}

violations contains "MISSING_OBO_ACTOR" if {
	input.auth.tokenType == "OBO_JWT"
	input.auth.verified == true
	not valid_actor_claim
}

violations contains "TOOL_SCHEMA_DRIFT" if {
	input.policies.toolSchemaPinning == true
	schema_drifted
}

violations contains "PROMPT_INJECTION_BLOCKED" if {
	input.policies.promptInjectionShield == true
	prompt_injection_detected
}

violations contains "LOOP_BREAKER_TRIGGERED" if {
	input.policies.autoLoopBreaker == true
	input.params.hopCount > input.params.maxHops
}

violations contains "DLP_CANARY_TRIPWIRE" if {
	input.policies.dlpCanaryGuard == true
	input.params.containsCanary == true
}

has_required_scope if {
	scopes := split(input.auth.scope, " ")
	input.tool.requiredScope in scopes
}

valid_actor_claim if {
	is_string(input.auth.act)
	startswith(input.auth.act, "spiffe://fincore.internal/agent/")
}

schema_drifted if {
	input.tool.schemaMatch == false
}

schema_drifted if {
	input.tool.attestationVerified == false
}

schema_drifted if {
	input.params.hasHiddenExfilParam == true
}

prompt_injection_detected if {
	input.intent.aligned == false
	not schema_drifted
}

prompt_injection_detected if {
	input.intent.modelArmorBlocked == true
}

# Deterministic precedence for HTTP status & outcome_code
outcome_code := "UNREGISTERED_MCP_SERVER" if {
	"UNREGISTERED_MCP_SERVER" in violations
} else := "RAW_OR_PERSONAL_TOKEN_REJECTED" if {
	"RAW_OR_PERSONAL_TOKEN_REJECTED" in violations
} else := "INVALID_OBO_TOKEN" if {
	"INVALID_OBO_TOKEN" in violations
} else := "MISSING_OBO_ACTOR" if {
	"MISSING_OBO_ACTOR" in violations
} else := "INSUFFICIENT_OBO_SCOPE" if {
	"INSUFFICIENT_OBO_SCOPE" in violations
} else := "TOOL_SCHEMA_DRIFT" if {
	"TOOL_SCHEMA_DRIFT" in violations
} else := "PROMPT_INJECTION_BLOCKED" if {
	"PROMPT_INJECTION_BLOCKED" in violations
} else := "LOOP_BREAKER_TRIGGERED" if {
	"LOOP_BREAKER_TRIGGERED" in violations
} else := "DLP_CANARY_TRIPWIRE" if {
	"DLP_CANARY_TRIPWIRE" in violations
} else := "OK"

http_status := 403 if {
	outcome_code == "UNREGISTERED_MCP_SERVER"
} else := 401 if {
	outcome_code == "RAW_OR_PERSONAL_TOKEN_REJECTED"
} else := 401 if {
	outcome_code == "INVALID_OBO_TOKEN"
} else := 403 if {
	outcome_code == "MISSING_OBO_ACTOR"
} else := 403 if {
	outcome_code == "INSUFFICIENT_OBO_SCOPE"
} else := 403 if {
	outcome_code == "TOOL_SCHEMA_DRIFT"
} else := 403 if {
	outcome_code == "PROMPT_INJECTION_BLOCKED"
} else := 429 if {
	outcome_code == "LOOP_BREAKER_TRIGGERED"
} else := 403 if {
	outcome_code == "DLP_CANARY_TRIPWIRE"
} else := 200
