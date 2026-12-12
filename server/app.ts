import {
  createBaseLabApp,
  verifyRouterSecret,
  type StateStore
} from '@c2pig/lab-runtime';
import type { AgentRuntimeEnv } from '../services/agent-runtime/orchestrator.ts';
import { handleAgentApi } from './agentApi.ts';
import { onRequestPost as invokePost } from './routes/invoke.ts';
import { onRequestPost as killSwitchPost } from './routes/kill-switch.ts';
import { onRequestPost as platformRunPost } from './routes/platform-run.ts';
import { onRequestPost as policyPost } from './routes/policy.ts';
import { onRequestPost as resetPost } from './routes/reset.ts';
import { onRequestGet as stateGet } from './routes/state.ts';

export { verifyRouterSecret };

export type CloudRunEnv = AgentRuntimeEnv;

export function createCloudRunApp(options?: {
  env?: CloudRunEnv;
  kv?: StateStore;
}) {
  return createBaseLabApp<CloudRunEnv>({
    labSlug: 'agentic-ai',
    env: options?.env,
    kv: options?.kv,
    // lab-runtime only forwards its own base variables, so the signing ones must be passed through explicitly.
    extraEnv: {
      GCP_KMS_KEY_VERSION: process.env.GCP_KMS_KEY_VERSION,
      KMS_SANDBOX_FALLBACK: process.env.KMS_SANDBOX_FALLBACK,
      KMS_FAIL_CLOSED: process.env.KMS_FAIL_CLOSED,
      LLM_FAIL_CLOSED: process.env.LLM_FAIL_CLOSED,
      AGENT_API_ENABLED: process.env.AGENT_API_ENABLED,
      AGENT_IDENTITY_ISSUER: process.env.AGENT_IDENTITY_ISSUER,
      AGENT_IDENTITY_AUDIENCE: process.env.AGENT_IDENTITY_AUDIENCE,
      AGENT_ENGINE_RESOURCE: process.env.AGENT_ENGINE_RESOURCE
    },
    registerRoutes(app, wrap) {
      app.get('/api/agentic-ai/state', wrap(stateGet));
      app.post('/api/agentic-ai/invoke', wrap(invokePost));
      app.post('/api/agentic-ai/policy', wrap(policyPost));
      app.post('/api/agentic-ai/kill-switch', wrap(killSwitchPost));
      app.post('/api/agentic-ai/reset', wrap(resetPost));
      app.post('/api/agentic-ai/platform-run', wrap(platformRunPost));
      // Agent-only MCP endpoint: outside /api/* on purpose (the agent holds no router secret). Off unless AGENT_API_ENABLED=true.
      app.all('/agent-api/*', wrap(({ request, env }) => handleAgentApi(request, env)));
    }
  });
}
