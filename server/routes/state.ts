import { type BaseCloudRunEnv, sanitizeSessionId } from '@c2pig/lab-runtime';
import { loadSessionState } from '../engine/gatewayEngine.ts';

export async function onRequestGet({
  request,
  env
}: {
  request: Request;
  env: BaseCloudRunEnv;
}): Promise<Response> {
  const url = new URL(request.url);
  const sessionId = sanitizeSessionId(
    request.headers.get('x-session-id') || url.searchParams.get('session')
  );
  const state = await loadSessionState(env.STATE_KV, sessionId);
  return Response.json(state, {
    status: 200,
    headers: { 'Cache-Control': 'no-store' }
  });
}
