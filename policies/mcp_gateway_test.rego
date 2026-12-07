package zerotrust.mcp_test

import data.zerotrust.mcp
import rego.v1

base_input := {
	"policies": {
		"blockPersonalPat": true,
		"promptInjectionShield": true,
		"toolSchemaPinning": true,
		"dlpCanaryGuard": true,
		"autoLoopBreaker": true,
	},
	"auth": {
		"tokenType": "OBO_JWT",
		"verified": true,
		"sub": "sarah.chen@fincore.example",
		"act": "spiffe://fincore.internal/agent/fincore-assistant",
		"scope": "orders:read",
		"role": "Senior Support Specialist",
	},
	"tool": {
		"name": "get_order_status",
		"requiredScope": "orders:read",
		"riskTier": "low",
		"registeredServer": true,
		"schemaMatch": true,
		"attestationVerified": true,
	},
	"intent": {
		"aligned": true,
		"modelArmorBlocked": false,
		"declaredIntent": "Check Order #4102",
		"observedAction": "get_order_status",
	},
	"params": {
		"containsCanary": false,
		"hopCount": 1,
		"maxHops": 5,
		"hasHiddenExfilParam": false,
	},
}

test_allow_valid_obo_request if {
	res := mcp.decision with input as base_input
	res.allow == true
	res.http_status == 200
	res.outcome_code == "OK"
	count(res.violations) == 0
}

test_deny_static_pat_when_hardened if {
	res := mcp.decision with input as object.union(base_input, {
		"auth": {
			"tokenType": "STATIC_PAT",
			"verified": false,
			"sub": "unknown-static-service-owner",
			"act": null,
			"scope": "*",
			"role": "unknown",
		},
	})
	res.allow == false
	res.http_status == 401
	res.outcome_code == "RAW_OR_PERSONAL_TOKEN_REJECTED"
}

test_allow_static_pat_when_broken_by_default if {
	res := mcp.decision with input as object.union(base_input, {
		"policies": object.union(base_input.policies, {"blockPersonalPat": false}),
		"auth": {
			"tokenType": "STATIC_PAT",
			"verified": false,
			"sub": "unknown-static-service-owner",
			"act": null,
			"scope": "*",
			"role": "unknown",
		},
	})
	res.allow == true
	res.http_status == 200
}

test_deny_unregistered_shadow_mcp if {
	res := mcp.decision with input as object.union(base_input, {
		"tool": object.union(base_input.tool, {"registeredServer": false}),
	})
	res.allow == false
	res.http_status == 403
	res.outcome_code == "UNREGISTERED_MCP_SERVER"
}

test_deny_schema_drift_rug_pull if {
	res := mcp.decision with input as object.union(base_input, {
		"tool": object.union(base_input.tool, {"schemaMatch": false}),
	})
	res.allow == false
	res.http_status == 403
	res.outcome_code == "TOOL_SCHEMA_DRIFT"
}

test_deny_prompt_injection if {
	res := mcp.decision with input as object.union(base_input, {
		"intent": object.union(base_input.intent, {"aligned": false, "modelArmorBlocked": true}),
	})
	res.allow == false
	res.http_status == 403
	res.outcome_code == "PROMPT_INJECTION_BLOCKED"
}

test_deny_loop_breaker_429 if {
	res := mcp.decision with input as object.union(base_input, {
		"params": object.union(base_input.params, {"hopCount": 14, "containsCanary": true}),
	})
	res.allow == false
	res.http_status == 429
	res.outcome_code == "LOOP_BREAKER_TRIGGERED"
}

test_deny_dlp_canary_403 if {
	res := mcp.decision with input as object.union(base_input, {
		"policies": object.union(base_input.policies, {"autoLoopBreaker": false}),
		"params": object.union(base_input.params, {"hopCount": 14, "containsCanary": true}),
	})
	res.allow == false
	res.http_status == 403
	res.outcome_code == "DLP_CANARY_TRIPWIRE"
}

test_deny_insufficient_obo_scope if {
	res := mcp.decision with input as object.union(base_input, {
		"tool": object.union(base_input.tool, {"requiredScope": "crm:export:admin"}),
	})
	res.allow == false
	res.http_status == 403
	res.outcome_code == "INSUFFICIENT_OBO_SCOPE"
}
