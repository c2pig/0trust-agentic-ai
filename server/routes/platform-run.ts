/**
 * POST /api/agentic-ai/platform-run (J08). Asks the comparison agent on Agent Runtime to make the same calls through the
 * platform egress Agent Gateway and our MCP gateway, and returns what each layer decided. Inside /api/*, so the Cloudflare
 * router secret applies. Reports `enabled: false` unless the agent API and the engine are configured.
 */
import { getGcpAccessToken, parseHardenedJsonRequest, parseOrCreateTraceparent, type GcpAuthEnv } from '@c2pig/lab-runtime';
import type { AgentRuntimeEnv } from '../../services/agent-runtime/orchestrator.ts';
import { buildDecisionEvent, emitDecisionEvent } from '../../services/telemetry/decisionEvent.ts';

export interface ComparisonRow { call: string; tool: string; platform: 'allow' | 'deny'; ours: 'allow' | 'deny' | 'error' | null; outcome: string | null }
interface EgressNote { dest: string; registry: string; status: number; decision: 'allow' | 'deny' }
interface MissionOutput { ok: boolean; rows: ComparisonRow[]; egress?: EgressNote[] }

const SAFE_DEST = /^\/agent-api\/[a-z]+$/;
const SAFE_REGISTRY = /^wb1-[a-z]+$/;

/** Keep only well-formed rows from the agent: it is untrusted input to this service. */
export function sanitizeRows(rows: unknown): ComparisonRow[] {
  if (!Array.isArray(rows)) return [];
  const t = (v: unknown, max = 80) => String(v ?? '').slice(0, max);
  return rows.slice(0, 12).map((r) => {
    const x = (r ?? {}) as Record<string, unknown>;
    return {
      call: t(x.call), tool: t(x.tool, 40),
      platform: x.platform === 'deny' ? 'deny' : 'allow',
      ours: x.ours === 'allow' || x.ours === 'deny' || x.ours === 'error' ? x.ours : null,
      outcome: x.outcome == null ? null : t(x.outcome, 60).replace(/[^A-Za-z0-9_]/g, '')
    } satisfies ComparisonRow;
  });
}

async function invokeAgent(env: AgentRuntimeEnv, input: Record<string, unknown>, fetchImpl: typeof fetch): Promise<MissionOutput> {
  const resource = env.AGENT_ENGINE_RESOURCE!;
  const region = resource.split('/locations/')[1]?.split('/')[0] ?? 'us-central1';
  const token = await getGcpAccessToken(env as GcpAuthEnv);
  if (!token) throw new Error('NO_GCP_TOKEN');
  const res = await fetchImpl(`https://${region}-aiplatform.googleapis.com/v1beta1/${resource}:query`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ classMethod: 'run_mission', input }),
    signal: AbortSignal.timeout(90_000)
  });
  if (!res.ok) {
    // Keep Google's own status and reason (no tokens or bodies of ours) so a 403 can be told apart: IAM, deny policy, or engine-level access.
    let detail = '';
    try {
      const j = (await res.json()) as { error?: { status?: string; message?: string; details?: Array<{ reason?: string }> } };
      detail = [j.error?.status, j.error?.details?.[0]?.reason, j.error?.message].filter(Boolean).join(' ').replace(/[^A-Za-z0-9_ .:/,'-]/g, '').slice(0, 240);
    } catch {
      /* non-JSON body */
    }
    throw new Error(`AGENT_QUERY_${res.status}${detail ? ` ${detail}` : ''}`);
  }
  return ((await res.json()) as { output?: MissionOutput }).output ?? { ok: false, rows: [] };
}

export async function onRequestPost({ request, env, fetchImpl = fetch }: { request: Request; env: AgentRuntimeEnv; fetchImpl?: typeof fetch }): Promise<Response> {
  const parsed = await parseHardenedJsonRequest(request, { requireSessionId: true });
  if (!parsed.ok) return parsed.response;
  const headers = { 'Cache-Control': 'no-store' };
  if (env.AGENT_API_ENABLED !== 'true' || !env.AGENT_ENGINE_RESOURCE || !env.AGENT_IDENTITY_AUDIENCE) {
    return Response.json({ enabled: false, rows: [] }, { headers });
  }
  const tp = parseOrCreateTraceparent(request.headers.get('traceparent')).traceparent;
  let out: MissionOutput;
  try {
    out = await invokeAgent(env, { base_url: env.AGENT_IDENTITY_AUDIENCE.replace(/\/$/, ''), audience: env.AGENT_IDENTITY_AUDIENCE, session_id: parsed.sessionId }, fetchImpl);
  } catch (e) {
    return Response.json({ enabled: true, ok: false, error: 'AGENT_UNAVAILABLE', message: `Agent Runtime call failed (${(e as Error).message}).`, rows: [] }, { status: 502, headers });
  }
  const rows = sanitizeRows(out.rows);
  // One decision event per platform decision (J08): the egress verdict, plus the registry entry that allowed the destination.
  const emitEnv = typeof process !== 'undefined' ? process.env : {};
  const ev = (type: string, system: string, action: string, status: number, code: string) =>
    emitDecisionEvent(buildDecisionEvent({ type, system, action, sessionId: parsed.sessionId, traceparent: tp, httpStatus: status, outcomeCode: code }), emitEnv);
  for (const n of (Array.isArray(out.egress) ? out.egress : []).slice(0, 10)) {
    if (!SAFE_DEST.test(String(n?.dest)) || !SAFE_REGISTRY.test(String(n?.registry))) continue;
    const denied = n.decision === 'deny';
    await ev(denied ? 'egress.denied' : 'egress.allowed', 'agent-gateway', `egress ${n.dest}`, denied ? 403 : 200, denied ? 'EGRESS_DENIED' : 'OK');
    if (!denied) await ev('registry.resolved', 'agent-registry', n.registry, 200, 'OK');
  }
  if (rows.some((r) => r.outcome === 'EGRESS_DENIED' && r.tool === '(none)')) await ev('egress.denied', 'agent-gateway', 'egress unregistered host', 403, 'EGRESS_DENIED');
  return Response.json({ enabled: true, ok: out.ok === true, rows }, { headers: { ...headers, traceparent: tp } });
}
