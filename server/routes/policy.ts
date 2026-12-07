import { type BaseCloudRunEnv, parseHardenedJsonRequest } from '@c2pig/lab-runtime';
import type { GuardrailPolicies } from '../../src/contracts/agenticAiContract.ts';
import {
  loadSessionState,
  saveSessionState,
  updatePolicies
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

  const rawPolicies = (parsed.body.policies ?? parsed.body) as Partial<GuardrailPolicies>;
  const state = await loadSessionState(env.STATE_KV, parsed.sessionId);
  const nextState = updatePolicies(state, rawPolicies);
  await saveSessionState(env.STATE_KV, nextState);

  return Response.json(nextState, {
    status: 200,
    headers: { 'Cache-Control': 'no-store' }
  });
}
