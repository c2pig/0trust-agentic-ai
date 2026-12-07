import {
  type BaseCloudRunEnv,
  parseHardenedJsonRequest,
  parseOrCreateTraceparent
} from '@c2pig/lab-runtime';
import {
  AGENT_ACTIONS,
  AGENT_USERS,
  type AgentActionId,
  type AgentUserId
} from '../../src/contracts/agenticAiContract.ts';
import {
  invokeAgentAction,
  loadSessionState,
  saveSessionState
} from '../engine/gatewayEngine.ts';

export async function onRequestPost({
  request,
  env
}: {
  request: Request;
  env: BaseCloudRunEnv;
}): Promise<Response> {
  const parsed = await parseHardenedJsonRequest(request, { requireSessionId: true });
  if (!parsed.ok) {
    return parsed.response;
  }

  const userId = String(parsed.body.userId || '').trim() as AgentUserId;
  const actionId = String(parsed.body.actionId || '').trim() as AgentActionId;

  if (!(userId in AGENT_USERS)) {
    return Response.json({ error: 'INVALID_USER_ID', userId }, { status: 400 });
  }
  if (!AGENT_ACTIONS.some((a) => a.id === actionId)) {
    return Response.json({ error: 'INVALID_ACTION_ID', actionId }, { status: 400 });
  }

  const trace = parseOrCreateTraceparent(request.headers.get('traceparent'));
  const state = await loadSessionState(env.STATE_KV, parsed.sessionId);
  const result = invokeAgentAction(state, { userId, actionId }, trace.traceparent);
  await saveSessionState(env.STATE_KV, result.state);

  return Response.json(result, {
    status: result.httpStatus,
    headers: {
      'Cache-Control': 'no-store',
      traceparent: trace.traceparent
    }
  });
}
