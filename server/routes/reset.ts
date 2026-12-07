import { type BaseCloudRunEnv, parseHardenedJsonRequest } from '@c2pig/lab-runtime';
import { createDefaultSessionState, saveSessionState } from '../engine/gatewayEngine.ts';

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

  const fresh = createDefaultSessionState(parsed.sessionId);
  await saveSessionState(env.STATE_KV, fresh);

  return Response.json(fresh, {
    status: 200,
    headers: { 'Cache-Control': 'no-store' }
  });
}
