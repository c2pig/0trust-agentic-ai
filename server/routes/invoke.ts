import { parseHardenedJsonRequest, parseOrCreateTraceparent } from '@c2pig/lab-runtime';
import {
  AGENT_ACTIONS,
  AGENT_USERS,
  type AgentActionId,
  type AgentUserId
} from '../../src/contracts/agenticAiContract.ts';
import {
  executeAgentActionVia7Planes,
  type AgentRuntimeEnv
} from '../../services/agent-runtime/orchestrator.ts';
import { loadSessionState, saveSessionState } from '../engine/gatewayEngine.ts';

export async function onRequestPost({
  request,
  env
}: {
  request: Request;
  env: AgentRuntimeEnv;
}): Promise<Response> {
  const parsed = await parseHardenedJsonRequest(request, { requireSessionId: true });
  if (!parsed.ok) {
    return parsed.response;
  }

  const userId = String(parsed.body.userId || '').trim() as AgentUserId;
  const actionId = String(parsed.body.actionId || '').trim() as AgentActionId;
  const serverId =
    typeof parsed.body.serverId === 'string' && parsed.body.serverId.trim().length > 0
      ? parsed.body.serverId.trim()
      : undefined;

  if (!(userId in AGENT_USERS)) {
    return Response.json({ error: 'INVALID_USER_ID', userId }, { status: 400 });
  }
  if (!AGENT_ACTIONS.some((a) => a.id === actionId)) {
    return Response.json({ error: 'INVALID_ACTION_ID', actionId }, { status: 400 });
  }

  const trace = parseOrCreateTraceparent(request.headers.get('traceparent'));
  const state = await loadSessionState(env.STATE_KV, parsed.sessionId);
  const result = await executeAgentActionVia7Planes({
    state,
    userId,
    actionId,
    serverId,
    traceparent: trace.traceparent,
    env,
    kv: env.STATE_KV
  });
  await saveSessionState(env.STATE_KV, result.state);

  return Response.json(result, {
    status: result.httpStatus,
    headers: {
      'Cache-Control': 'no-store',
      traceparent: trace.traceparent
    }
  });
}
