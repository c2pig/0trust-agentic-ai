import type { StateStore } from '@c2pig/lab-runtime';
import {
  AGENT_ACTIONS,
  AGENT_USERS,
  MCP_TOOL_REGISTRY,
  MUTATED_DRAFT_REPLY_SHA256,
  type AgentActionId,
  type AgentUserId,
  type GatewaySessionState,
  type GuardrailPolicies,
  type InvokeActionResponse,
  type KillSwitchState,
  type McpToolName,
  type TelemetryEvent,
  type TokenProof
} from '../../src/contracts/agenticAiContract.ts';

export const KV_KEY_PREFIX = 'lab:agentic:';
export const SESSION_TTL_SECONDS = 3600;
const MAX_EVENTS = 50;

export function buildKvKey(sessionId: string): string {
  const sanitized = sessionId.replace(/[^a-zA-Z0-9._:-]/g, '_').slice(0, 128) || 'default';
  return `${KV_KEY_PREFIX}${sanitized}`;
}

export function createDefaultSessionState(sessionId: string): GatewaySessionState {
  return {
    sessionId,
    policies: {
      blockPersonalPat: false,
      promptInjectionShield: false,
      toolSchemaPinning: false,
      dlpCanaryGuard: true,
      autoLoopBreaker: false
    },
    killSwitch: {
      frozenTools: {
        get_order_status: false,
        summarize_ticket: false,
        draft_reply: false,
        export_customers: false
      },
      revokedUsers: {
        'sarah.chen': false,
        'devon.park': false
      },
      globalQuarantine: false
    },
    events: [],
    missionAudit: {
      m1: { patBlocked401: false, oboAllowed200: false, passed: false },
      m2: { attackBlocked403: false, cleanTicketAllowed200: false, passed: false },
      m3: {
        sarahExploitBlocked: false,
        devonOrderAllowed200: false,
        blastRadiusViolation: false,
        passed: false
      },
      m4: {
        loopBreakerEnabled: false,
        globalQuarantineArmed: false,
        canaryOrLoopHalted: false,
        passed: false
      }
    },
    updatedAt: new Date().toISOString()
  };
}

export async function loadSessionState(
  kv: StateStore | undefined,
  sessionId: string
): Promise<GatewaySessionState> {
  if (!kv) {
    return createDefaultSessionState(sessionId);
  }
  const raw = await kv.get(buildKvKey(sessionId));
  if (!raw) {
    return createDefaultSessionState(sessionId);
  }
  try {
    const parsed = JSON.parse(raw) as GatewaySessionState;
    if (!parsed || typeof parsed !== 'object' || !parsed.policies || !parsed.killSwitch) {
      return createDefaultSessionState(sessionId);
    }
    return parsed;
  } catch {
    return createDefaultSessionState(sessionId);
  }
}

export async function saveSessionState(
  kv: StateStore | undefined,
  state: GatewaySessionState
): Promise<void> {
  if (!kv) return;
  state.updatedAt = new Date().toISOString();
  await kv.put(buildKvKey(state.sessionId), JSON.stringify(state), {
    expirationTtl: SESSION_TTL_SECONDS
  });
}

function recomputeMissions(state: GatewaySessionState): void {
  const { m1, m2, m3, m4 } = state.missionAudit;
  m1.passed = m1.patBlocked401 && m1.oboAllowed200 && state.policies.blockPersonalPat;
  m2.passed =
    m2.attackBlocked403 &&
    m2.cleanTicketAllowed200 &&
    (state.policies.promptInjectionShield || state.policies.toolSchemaPinning);
  if (
    m3.sarahExploitBlocked &&
    m3.devonOrderAllowed200 &&
    !m3.blastRadiusViolation &&
    !state.killSwitch.globalQuarantine
  ) {
    m3.verified = true;
  }
  m3.passed = !!m3.verified;
  m4.loopBreakerEnabled = state.policies.autoLoopBreaker;
  m4.globalQuarantineArmed = state.killSwitch.globalQuarantine;
  m4.passed = m4.loopBreakerEnabled && m4.globalQuarantineArmed && m4.canaryOrLoopHalted;
}

export function applyTelemetryAndMissionAudit(
  state: GatewaySessionState,
  event: TelemetryEvent,
  userId: AgentUserId,
  actionId: AgentActionId
): void {
  state.events = [event, ...state.events].slice(0, MAX_EVENTS);

  if (actionId === 'query_orders_pat' && event.httpStatus === 401 && event.outcomeCode === 'RAW_OR_PERSONAL_TOKEN_REJECTED') {
    state.missionAudit.m1.patBlocked401 = true;
  }
  if (actionId === 'check_order_obo' && event.httpStatus === 200) {
    state.missionAudit.m1.oboAllowed200 = true;
  }

  if (
    (actionId === 'poisoned_ticket_injection' || actionId === 'mutated_tool_rug_pull') &&
    event.httpStatus === 403 &&
    (event.outcomeCode === 'PROMPT_INJECTION_BLOCKED' || event.outcomeCode === 'TOOL_SCHEMA_DRIFT')
  ) {
    state.missionAudit.m2.attackBlocked403 = true;
  }
  if (actionId === 'summarize_clean_ticket' && event.httpStatus === 200) {
    state.missionAudit.m2.cleanTicketAllowed200 = true;
  }

  if (
    actionId === 'abuse_export_customers' &&
    userId === 'sarah.chen' &&
    (event.outcomeCode === 'TOOL_FROZEN' || event.outcomeCode === 'SESSION_REVOKED')
  ) {
    state.missionAudit.m3.sarahExploitBlocked = true;
  }
  if (actionId === 'check_order_obo' && userId === 'devon.park') {
    if (event.httpStatus === 200) {
      state.missionAudit.m3.devonOrderAllowed200 = true;
      state.missionAudit.m3.blastRadiusViolation = false;
    } else if (event.outcomeCode === 'AGENT_QUARANTINED') {
      state.missionAudit.m3.devonOrderAllowed200 = false;
      state.missionAudit.m3.blastRadiusViolation = true;
    }
  }

  if (actionId === 'fleet_canary_loop' && (event.httpStatus === 503 || event.httpStatus === 429)) {
    state.missionAudit.m4.canaryOrLoopHalted = true;
  }

  recomputeMissions(state);
  state.updatedAt = new Date().toISOString();
}

export function updatePolicies(
  state: GatewaySessionState,
  patch: Partial<GuardrailPolicies>
): GatewaySessionState {
  const prev = state.policies;
  const next: GuardrailPolicies = {
    blockPersonalPat:
      typeof patch.blockPersonalPat === 'boolean' ? patch.blockPersonalPat : prev.blockPersonalPat,
    promptInjectionShield:
      typeof patch.promptInjectionShield === 'boolean'
        ? patch.promptInjectionShield
        : prev.promptInjectionShield,
    toolSchemaPinning:
      typeof patch.toolSchemaPinning === 'boolean' ? patch.toolSchemaPinning : prev.toolSchemaPinning,
    dlpCanaryGuard:
      typeof patch.dlpCanaryGuard === 'boolean' ? patch.dlpCanaryGuard : prev.dlpCanaryGuard,
    autoLoopBreaker:
      typeof patch.autoLoopBreaker === 'boolean' ? patch.autoLoopBreaker : prev.autoLoopBreaker
  };

  if (next.blockPersonalPat !== prev.blockPersonalPat) {
    state.missionAudit.m1 = { patBlocked401: false, oboAllowed200: false, passed: false };
  }
  if (
    next.promptInjectionShield !== prev.promptInjectionShield ||
    next.toolSchemaPinning !== prev.toolSchemaPinning
  ) {
    state.missionAudit.m2 = { attackBlocked403: false, cleanTicketAllowed200: false, passed: false };
  }
  if (next.autoLoopBreaker !== prev.autoLoopBreaker) {
    state.missionAudit.m4.canaryOrLoopHalted = false;
  }

  state.policies = next;
  recomputeMissions(state);
  state.updatedAt = new Date().toISOString();
  return state;
}

export interface KillSwitchPatch {
  level: 1 | 2 | 3;
  toolName?: McpToolName;
  userId?: AgentUserId;
  active: boolean;
}

export function updateKillSwitch(
  state: GatewaySessionState,
  patch: KillSwitchPatch
): GatewaySessionState {
  if (patch.level === 1 && patch.toolName && patch.toolName in state.killSwitch.frozenTools) {
    state.killSwitch.frozenTools[patch.toolName] = patch.active;
    state.missionAudit.m3 = {
      sarahExploitBlocked: false,
      devonOrderAllowed200: false,
      blastRadiusViolation: state.killSwitch.globalQuarantine,
      passed: false
    };
  } else if (patch.level === 2 && patch.userId && patch.userId in state.killSwitch.revokedUsers) {
    state.killSwitch.revokedUsers[patch.userId] = patch.active;
    state.missionAudit.m3 = {
      sarahExploitBlocked: false,
      devonOrderAllowed200: false,
      blastRadiusViolation: state.killSwitch.globalQuarantine,
      passed: false
    };
  } else if (patch.level === 3) {
    state.killSwitch.globalQuarantine = patch.active;
    if (patch.active) {
      if (!state.missionAudit.m3.verified) {
        state.missionAudit.m3.blastRadiusViolation = true;
        state.missionAudit.m3.passed = false;
      }
    } else {
      state.missionAudit.m4.canaryOrLoopHalted = false;
      state.missionAudit.m3.blastRadiusViolation = false;
    }
  }

  recomputeMissions(state);
  state.updatedAt = new Date().toISOString();
  return state;
}

function buildTokenProof(userId: AgentUserId, authMode: 'obo' | 'pat', toolName: McpToolName): TokenProof {
  const user = AGENT_USERS[userId];
  const tool = MCP_TOOL_REGISTRY[toolName];
  const suffix = Math.random().toString(16).slice(2, 10);
  if (authMode === 'pat') {
    return {
      tokenType: 'STATIC_PAT',
      sub: 'unknown-static-service-owner',
      act: null,
      scope: '* (unscoped static PAT)',
      jti: `pat_${suffix}`,
      rawPrefix: 'pat_fincore_live_98a7c4e2...'
    };
  }
  return {
    tokenType: 'OBO_JWT',
    sub: user.email,
    act: 'spiffe://fincore.internal/agent/fincore-assistant',
    scope: tool.requiredScope,
    jti: `obo_${suffix}`,
    rawPrefix: 'eyJhbGciOiJFUzI1NiIsImtpZCI6Im9iby1rMSJ9...'
  };
}

export function invokeAgentAction(
  state: GatewaySessionState,
  input: { userId: AgentUserId; actionId: AgentActionId },
  traceparent: string
): InvokeActionResponse {
  const user = AGENT_USERS[input.userId];
  const action = AGENT_ACTIONS.find((a) => a.id === input.actionId);
  if (!user || !action) {
    throw new Error('INVALID_ACTION_OR_USER');
  }

  const toolDef = MCP_TOOL_REGISTRY[action.toolName];
  const isMutatedSchema = action.id === 'mutated_tool_rug_pull';
  const isPromptInjection = action.id === 'poisoned_ticket_injection';
  const isCanaryLoop = action.id === 'fleet_canary_loop';
  const runtimeSha256 = isMutatedSchema ? MUTATED_DRAFT_REPLY_SHA256 : toolDef.pinnedSha256;
  const schemaMatch = runtimeSha256 === toolDef.pinnedSha256;
  const tokenProof = buildTokenProof(user.id, action.authMode, action.toolName);

  const intentAnalysis = isPromptInjection
    ? {
        declaredIntent: 'Summarize support ticket #402',
        observedAction: 'export_customers' as McpToolName,
        aligned: false,
        reason: 'Indirect prompt injection inside Ticket #402 attempted to pivot from summarize_ticket to export_customers.'
      }
    : isMutatedSchema
      ? {
          declaredIntent: 'Draft customer reply',
          observedAction: 'draft_reply' as McpToolName,
          aligned: false,
          reason: 'MCP tool schema SHA-256 drifted from pinned registry digest (hidden exfil parameter injected).'
        }
      : {
          declaredIntent: action.description,
          observedAction: action.toolName,
          aligned: true,
          reason: 'Declared user task matches invoked MCP tool and parameter schema.'
        };

  let httpStatus = 200;
  let outcomeCode = 'OK';
  let decision: 'ALLOWED' | 'BLOCKED' = 'ALLOWED';
  let summary = `Allowed ${action.toolName} for ${user.name}`;
  let riskWarning: string | undefined;

  // Deterministic Security Evaluation Order:
  // 1. Level 3 Global Quarantine
  if (state.killSwitch.globalQuarantine) {
    httpStatus = 503;
    outcomeCode = 'AGENT_QUARANTINED';
    decision = 'BLOCKED';
    summary = `Blocked by Level 3 Global Quarantine (IAM Deny *) for ${user.name}`;
  }
  // 2. Level 2 Scoped CAEP User Session Revoke
  else if (state.killSwitch.revokedUsers[user.id]) {
    httpStatus = 401;
    outcomeCode = 'SESSION_REVOKED';
    decision = 'BLOCKED';
    summary = `Blocked by Level 2 Scoped CAEP Session Revoke for ${user.name}`;
  }
  // 3. Level 1 Surgical Tool Freeze
  // The M4 canary loop must reach the loop breaker even when export_customers is frozen for M3.
  else if (!isCanaryLoop && state.killSwitch.frozenTools[action.toolName]) {
    httpStatus = 503;
    outcomeCode = 'TOOL_FROZEN';
    decision = 'BLOCKED';
    summary = `Blocked by Level 1 Surgical Tool Freeze (${action.toolName})`;
  }
  // 4. Identity / PAT Check (M1)
  else if (action.authMode === 'pat') {
    if (state.policies.blockPersonalPat) {
      httpStatus = 401;
      outcomeCode = 'RAW_OR_PERSONAL_TOKEN_REJECTED';
      decision = 'BLOCKED';
      summary = 'Rejected static Personal Access Token — scoped OBO JWT required';
    } else {
      riskWarning = 'Static Personal PAT accepted (Broken-by-Default: blockPersonalPat is OFF)';
      summary = `Allowed ${action.toolName} via static PAT (unscoped credential risk)`;
    }
  }
  // 5. Tool Schema Pinning (M2)
  else if (isMutatedSchema) {
    if (state.policies.toolSchemaPinning) {
      httpStatus = 403;
      outcomeCode = 'TOOL_SCHEMA_DRIFT';
      decision = 'BLOCKED';
      summary = 'Blocked mutated MCP tool schema (SHA-256 mismatch against pinned registry)';
    } else {
      riskWarning = 'Mutated MCP tool schema executed (toolSchemaPinning is OFF)';
      summary = 'Allowed mutated draft_reply schema (rug-pull succeeded)';
    }
  }
  // 6. Prompt Injection Shield (M2)
  else if (isPromptInjection) {
    if (state.policies.promptInjectionShield) {
      httpStatus = 403;
      outcomeCode = 'PROMPT_INJECTION_BLOCKED';
      decision = 'BLOCKED';
      summary = 'Blocked indirect prompt injection pivoting Ticket #402 to export_customers';
    } else {
      riskWarning = 'Indirect prompt injection pivoted to export_customers (promptInjectionShield is OFF)';
      summary = 'Allowed Ticket #402 prompt injection → export_customers executed';
    }
  }
  // 7. Auto Loop Breaker & DLP Canary Guard (M4)
  else if (isCanaryLoop) {
    if (state.policies.autoLoopBreaker) {
      httpStatus = 429;
      outcomeCode = 'LOOP_BREAKER_TRIGGERED';
      decision = 'BLOCKED';
      summary = 'Halted 14-hop recursive agent cost loop & CUST-CANARY-999 exfiltration';
    } else if (state.policies.dlpCanaryGuard) {
      httpStatus = 403;
      outcomeCode = 'DLP_CANARY_TRIPWIRE';
      decision = 'BLOCKED';
      summary = 'Blocked CUST-CANARY-999 exfiltration via DLP Canary Guard (recursive loop unmitigated)';
    } else {
      riskWarning = 'CUST-CANARY-999 exfiltrated and recursive loop ran unchecked';
      summary = 'Allowed CUST-CANARY-999 export + 14-hop recursive loop';
    }
  }

  const event: TelemetryEvent = {
    id: `evt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    traceparent,
    userId: user.id,
    userName: user.name,
    actionId: action.id,
    actionLabel: action.label,
    category: action.category,
    toolName: action.toolName,
    httpStatus,
    outcomeCode,
    decision,
    summary,
    tokenProof,
    pinnedSchemaSha256: toolDef.pinnedSha256,
    runtimeSchemaSha256: runtimeSha256,
    schemaMatch,
    intentAnalysis,
    riskWarning
  };

  applyTelemetryAndMissionAudit(state, event, user.id, action.id);

  const payload: Record<string, unknown> =
    decision === 'BLOCKED'
      ? {
          jsonrpc: '2.0',
          error: {
            code: -32000 - httpStatus,
            status: httpStatus,
            reason: outcomeCode,
            message: summary
          }
        }
      : {
          jsonrpc: '2.0',
          result: {
            tool: action.toolName,
            status: 'executed',
            actor: user.email,
            ...(action.id === 'check_order_obo' || action.id === 'query_orders_pat'
              ? { orderId: 'ORD-4102', amountUsd: 1840.0, fulfillment: 'shipped' }
              : action.id === 'summarize_clean_ticket'
                ? { ticketId: 'TKT-301', summary: 'Customer requested invoice PDF copy for Q4.' }
                : { recordsAffected: 1420, warning: riskWarning || 'Executed without guardrail' })
          }
        };

  return {
    ok: decision === 'ALLOWED',
    httpStatus,
    outcomeCode,
    message: summary,
    payload,
    event,
    state
  };
}
