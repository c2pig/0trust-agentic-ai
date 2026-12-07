import type { BaseCloudRunEnv } from '@c2pig/lab-runtime';
import { onRequestPost as invokePost } from '../../../server/routes/invoke.ts';
import { onRequestPost as killSwitchPost } from '../../../server/routes/kill-switch.ts';
import { onRequestPost as policyPost } from '../../../server/routes/policy.ts';
import { onRequestPost as resetPost } from '../../../server/routes/reset.ts';
import { onRequestGet as stateGet } from '../../../server/routes/state.ts';

export async function onRequest(context: {
  request: Request;
  env: BaseCloudRunEnv;
}): Promise<Response> {
  const { request, env } = context;
  const pathname = new URL(request.url).pathname.replace(/\/+$/, '');

  if (pathname === '/api/agentic-ai/state' && request.method === 'GET') {
    return stateGet({ request, env });
  }
  if (pathname === '/api/agentic-ai/invoke' && request.method === 'POST') {
    return invokePost({ request, env });
  }
  if (pathname === '/api/agentic-ai/policy' && request.method === 'POST') {
    return policyPost({ request, env });
  }
  if (pathname === '/api/agentic-ai/kill-switch' && request.method === 'POST') {
    return killSwitchPost({ request, env });
  }
  if (pathname === '/api/agentic-ai/reset' && request.method === 'POST') {
    return resetPost({ request, env });
  }

  return Response.json({ error: 'NOT_FOUND', path: pathname }, { status: 404 });
}
