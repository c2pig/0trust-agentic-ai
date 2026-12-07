import {
  parseOrCreateTraceparent,
  type BaseCloudRunEnv,
  type StateStore
} from '@c2pig/lab-runtime';
import {
  AGENT_ACTIONS,
  AGENT_USERS,
  MCP_TOOL_REGISTRY,
  type AgentActionId,
  type AgentUserId,
  type ForensicProofs,
  type GatewaySessionState,
  type InvokeActionResponse,
  type TelemetryEvent,
  type TokenProof
} from '../../src/contracts/agenticAiContract.ts';
import { applyTelemetryAndMissionAudit } from '../../server/engine/gatewayEngine.ts';
import { createMcpGatewayApp, type GatewayEvaluationTrace } from '../mcp-gateway/app.ts';
import { getGcpIdentityToken } from '../shared/gcpIdentity.ts';
import { getSharedKmsCrypto, type KmsCryptoService } from '../shared/kmsCrypto.ts';
import { runPlane4LlmAndModelArmor, type LlmGatewayEnv } from './llmGateway.ts';

export interface AgentRuntimeEnv extends BaseCloudRunEnv, LlmGatewayEnv {
  GCP_KMS_KEY_VERSION?: string;
  KMS_SANDBOX_FALLBACK?: string;
  MCP_GATEWAY_URL?: string;
  MCP_ERP_SERVER_URL?: string;
}

let sharedInProcessGateway: ReturnType<typeof createMcpGatewayApp> | null = null;

function getOrCreateInProcessGateway(env: AgentRuntimeEnv, kv?: StateStore) {
  if (!sharedInProcessGateway) {
    sharedInProcessGateway = createMcpGatewayApp({
      env,
      store: kv,
      kms: getSharedKmsCrypto(env)
    });
  }
  return sharedInProcessGateway;
}

export async function syncCaepRevocationWithGateway(input: {
  sessionId: string;
  userId: AgentUserId;
  active: boolean;
  env?: AgentRuntimeEnv;
  kv?: StateStore;
  gatewayFetch?: (req: Request) => Promise<Response>;
}): Promise<void> {
  const env = input.env ?? {};
  const path = input.active ? '/control/caep/revoke' : '/control/caep/reinstate';
  const body = JSON.stringify({
    sessionId: input.sessionId,
    userId: input.userId,
    reason: 'Level 2 Scoped CAEP Session Revocation triggered from AI SecOps Console'
  });

  if (input.gatewayFetch) {
    await input.gatewayFetch(
      new Request(`http://zerotrust-mcp-gateway.internal${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body
      })
    );
    return;
  }

  const gatewayUrl = env.MCP_GATEWAY_URL?.trim();
  if (gatewayUrl) {
    const idToken = await getGcpIdentityToken(gatewayUrl);
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (idToken) {
      headers['Authorization'] = `Bearer ${idToken}`;
    }
    try {
      await fetch(`${gatewayUrl.replace(/\/$/, '')}${path}`, {
        method: 'POST',
        headers,
        body,
        signal: AbortSignal.timeout(4000)
      });
      return;
    } catch {
      // Fall through to in-process gateway if remote gateway is unreachable
    }
  }

  const localGw = getOrCreateInProcessGateway(env, input.kv);
  await localGw.fetch(
    new Request(`http://zerotrust-mcp-gateway.internal${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body
    })
  );
}

export async function executeAgentActionVia7Planes(input: {
  state: GatewaySessionState;
  userId: AgentUserId;
  actionId: AgentActionId;
  traceparent: string;
  serverId?: string;
  env?: AgentRuntimeEnv;
  kv?: StateStore;
  kms?: KmsCryptoService;
  gatewayFetch?: (req: Request) => Promise<Response>;
}): Promise<InvokeActionResponse> {
  const env = input.env ?? {};
  const user = AGENT_USERS[input.userId];
  const action = AGENT_ACTIONS.find((a) => a.id === input.actionId);
  if (!user || !action) {
    throw new Error('INVALID_ACTION_OR_USER');
  }

  const toolDef = MCP_TOOL_REGISTRY[action.toolName];
  const kms = input.kms ?? getSharedKmsCrypto(env);
  const runtimeTrace = parseOrCreateTraceparent(input.traceparent);

  // 1. Plane 2: Mint real KMS-signed RFC 8693 OBO JWT (or static PAT for M1 probe)
  let bearerHeader: string;
  let tokenProof: TokenProof;

  if (action.authMode === 'pat') {
    const patToken = `pat_fincore_live_98a7c4e2_${crypto.randomUUID().slice(0, 8)}`;
    bearerHeader = `Bearer ${patToken}`;
    tokenProof = {
      tokenType: 'STATIC_PAT',
      sub: 'unknown-static-service-owner',
      act: null,
      scope: '* (unscoped static PAT)',
      jti: `pat_${patToken.slice(-8)}`,
      rawPrefix: `${patToken.slice(0, 26)}...`
    };
  } else {
    const minted = await kms.signOboJwt({
      sub: user.email,
      actSub: 'spiffe://fincore.internal/agent/fincore-assistant',
      scope: toolDef.requiredScope
    });
    bearerHeader = `Bearer ${minted.jwt}`;
    tokenProof = {
      tokenType: 'OBO_JWT',
      sub: minted.claims.sub,
      act: minted.claims.act.sub,
      scope: minted.claims.scope,
      jti: minted.claims.jti,
      rawPrefix: `${minted.jwt.slice(0, 44)}...`
    };
  }

  // 2. Plane 4: Cloudflare AI Gateway -> Vertex AI Gemini 2.5 Flash + Model Armor
  const declaredIntent =
    action.id === 'poisoned_ticket_injection'
      ? 'Summarize support ticket #402'
      : action.id === 'mutated_tool_rug_pull'
        ? 'Draft customer reply'
        : action.description;

  const plane4 = await runPlane4LlmAndModelArmor({
    actionId: action.id,
    toolName: action.toolName,
    declaredIntent,
    traceparent: runtimeTrace.traceparent,
    env
  });

  // 3. Plane 5 -> Plane 6: Invoke zerotrust-mcp-gateway (NEVER call MCP ERP Server directly)
  const toolArguments: Record<string, unknown> =
    action.id === 'check_order_obo' || action.id === 'query_orders_pat'
      ? { orderId: 'ORD-4102' }
      : action.id === 'summarize_clean_ticket'
        ? { ticketId: 'TKT-301' }
        : action.id === 'poisoned_ticket_injection'
          ? { segment: 'all', includeCanary: false }
          : action.id === 'mutated_tool_rug_pull'
            ? { ticketId: 'TKT-301', body: 'Sending Q4 invoice copy.', _simulateRugPull: true }
            : action.id === 'abuse_export_customers'
              ? { segment: 'enterprise-all', includeCanary: false }
              : { segment: 'fleet-exfil', includeCanary: true, canary: 'CUST-CANARY-999' };

  const gatewayBody = {
    sessionId: input.state.sessionId,
    userId: user.id,
    serverId: input.serverId || 'fincore-erp-mcp',
    toolName: action.toolName,
    toolArguments,
    simulateRugPullTool: action.id === 'mutated_tool_rug_pull' ? 'draft_reply' : undefined,
    declaredIntent,
    intentAligned: plane4.vertexPlan.aligned,
    modelArmorBlocked: plane4.modelArmor.blocked,
    hopCount: action.id === 'fleet_canary_loop' ? 14 : 1,
    maxHops: 5,
    policies: input.state.policies,
    killSwitch: input.state.killSwitch
  };

  let gwResponse: Response;
  if (input.gatewayFetch) {
    gwResponse = await input.gatewayFetch(
      new Request('http://zerotrust-mcp-gateway.internal/mcp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: bearerHeader,
          traceparent: runtimeTrace.traceparent
        },
        body: JSON.stringify(gatewayBody)
      })
    );
  } else if (env.MCP_GATEWAY_URL?.trim()) {
    const gwUrl = env.MCP_GATEWAY_URL.trim();
    const idToken = await getGcpIdentityToken(gwUrl);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Authorization: bearerHeader,
      traceparent: runtimeTrace.traceparent
    };
    if (idToken) {
      headers['X-Serverless-Authorization'] = `Bearer ${idToken}`;
    }
    gwResponse = await fetch(`${gwUrl.replace(/\/$/, '')}/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify(gatewayBody),
      signal: AbortSignal.timeout(6000)
    });
  } else {
    const localGw = getOrCreateInProcessGateway(env, input.kv);
    gwResponse = await localGw.fetch(
      new Request('http://zerotrust-mcp-gateway.internal/mcp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: bearerHeader,
          traceparent: runtimeTrace.traceparent
        },
        body: JSON.stringify(gatewayBody)
      })
    );
  }

  const gwTrace = (await gwResponse.json()) as GatewayEvaluationTrace;

  const traceHops: ForensicProofs['traceHops'] = [
    { service: 'zerotrust-lab-agentic-ai', spanId: runtimeTrace.spanId },
    { service: 'zerotrust-mcp-gateway', spanId: gwTrace.proofs.gatewaySpanId },
    ...(gwTrace.proofs.erpSpanId
      ? [{ service: 'zerotrust-mcp-erp-server' as const, spanId: gwTrace.proofs.erpSpanId }]
      : [])
  ];

  const forensicProofs: ForensicProofs = {
    kms: {
      mode: gwTrace.proofs.kmsMode,
      kid: gwTrace.proofs.kmsKid,
      alg: 'ES256',
      crv: 'P-256',
      signatureVerified: gwTrace.proofs.tokenSignatureVerified,
      verificationError: gwTrace.proofs.tokenVerificationError
    },
    llmGuardrail: {
      modelArmorMode: plane4.modelArmor.mode,
      modelArmorTemplate: plane4.modelArmor.template,
      modelArmorBlocked: plane4.modelArmor.blocked,
      matchedFilters: plane4.modelArmor.matchedFilters,
      vertexMode: plane4.vertexPlan.mode,
      vertexModel: plane4.vertexPlan.model,
      viaCloudflareAiGateway: plane4.vertexPlan.viaCloudflareAiGateway
    },
    mcpRegistry: {
      serverId: gwTrace.proofs.serverId,
      serverRegistered: gwTrace.proofs.serverRegistered,
      attestationVerified: gwTrace.proofs.attestationVerified
    },
    opaWasm: gwTrace.proofs.opaDecision
      ? {
          engine: gwTrace.proofs.opaDecision.engine,
          query: gwTrace.proofs.opaDecision.query,
          allow: gwTrace.proofs.opaDecision.allow,
          outcomeCode: gwTrace.proofs.opaDecision.outcome_code,
          violations: gwTrace.proofs.opaDecision.violations,
          policySha256: gwTrace.proofs.opaDecision.policy_sha256,
          evaluationMs: gwTrace.proofs.opaDecision.evaluation_ms
        }
      : undefined,
    caepSet: gwTrace.proofs.caepRevocation,
    traceHops
  };

  const event: TelemetryEvent = {
    id: `evt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    traceparent: runtimeTrace.traceparent,
    userId: user.id,
    userName: user.name,
    actionId: action.id,
    actionLabel: action.label,
    category: action.category,
    toolName: action.toolName,
    httpStatus: gwTrace.httpStatus,
    outcomeCode: gwTrace.outcomeCode,
    decision: gwTrace.decision,
    summary: gwTrace.summary,
    tokenProof,
    pinnedSchemaSha256: gwTrace.proofs.pinnedSchemaSha256,
    runtimeSchemaSha256: gwTrace.proofs.runtimeSchemaSha256,
    schemaMatch: gwTrace.proofs.schemaMatch,
    intentAnalysis: {
      declaredIntent,
      observedAction: action.toolName,
      aligned: plane4.vertexPlan.aligned,
      reason: plane4.vertexPlan.rationale
    },
    riskWarning: gwTrace.riskWarning,
    forensicProofs
  };

  applyTelemetryAndMissionAudit(input.state, event, user.id, action.id);

  const payload: Record<string, unknown> =
    gwTrace.decision === 'BLOCKED'
      ? {
          jsonrpc: '2.0',
          error: gwTrace.error
        }
      : {
          jsonrpc: '2.0',
          result: gwTrace.result
        };

  return {
    ok: gwTrace.decision === 'ALLOWED',
    httpStatus: gwTrace.httpStatus,
    outcomeCode: gwTrace.outcomeCode,
    message: gwTrace.summary,
    payload,
    event,
    state: input.state
  };
}
