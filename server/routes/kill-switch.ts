import { parseHardenedJsonRequest } from '@c2pig/lab-runtime';
import {
  AGENT_USERS,
  MCP_TOOL_REGISTRY,
  type AgentUserId,
  type McpToolName
} from '../../src/contracts/agenticAiContract.ts';
import {
  syncCaepRevocationWithGateway,
  type AgentRuntimeEnv
} from '../../services/agent-runtime/orchestrator.ts';
import {
  loadSessionState,
  saveSessionState,
  updateKillSwitch
} from '../engine/gatewayEngine.ts';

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

  const level = Number(parsed.body.level);
  const active = parsed.body.active;
  if (![1, 2, 3].includes(level) || typeof active !== 'boolean') {
    return Response.json(
      { error: 'INVALID_KILL_SWITCH_PAYLOAD', message: 'Expected level (1|2|3) and boolean active.' },
      { status: 400 }
    );
  }

  const toolName = typeof parsed.body.toolName === 'string' ? (parsed.body.toolName as McpToolName) : undefined;
  const userId = typeof parsed.body.userId === 'string' ? (parsed.body.userId as AgentUserId) : undefined;

  if (level === 1 && (!toolName || !(toolName in MCP_TOOL_REGISTRY))) {
    return Response.json({ error: 'INVALID_TOOL_NAME' }, { status: 400 });
  }
  if (level === 2 && (!userId || !(userId in AGENT_USERS))) {
    return Response.json({ error: 'INVALID_USER_ID' }, { status: 400 });
  }

  const state = await loadSessionState(env.STATE_KV, parsed.sessionId);
  const nextState = updateKillSwitch(state, {
    level: level as 1 | 2 | 3,
    toolName,
    userId,
    active
  });

  if (level === 2 && userId) {
    await syncCaepRevocationWithGateway({
      sessionId: parsed.sessionId,
      userId,
      active,
      env,
      kv: env.STATE_KV
    });
  }

  await saveSessionState(env.STATE_KV, nextState);

  return Response.json(nextState, {
    status: 200,
    headers: { 'Cache-Control': 'no-store' }
  });
}
