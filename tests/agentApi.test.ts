import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { actionFor, handleAgentApi, MCP_TOOLS, type AgentApiEnv } from '../server/agentApi.ts';
import { agentSpiffeId } from '../services/identity/agentIdentity.ts';

const ENV = { AGENT_API_ENABLED: 'true', KMS_SANDBOX_FALLBACK: 'true', LLM_SANDBOX_FALLBACK: 'true' } as unknown as AgentApiEnv;
const verifier = (ok: boolean) => ({ verify: async () => (ok ? { ok: true, spiffeId: 'spiffe://x/y' } : { ok: false, reason: 'BAD_SIGNATURE' }) });
const call = (body: unknown, env: AgentApiEnv, v: ReturnType<typeof verifier> | null, headers: Record<string, string> = { authorization: 'Bearer t', 'x-session-id': 's1' }) =>
  handleAgentApi(new Request('https://x.example/agent-api/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) }), env, v);
const rpc = (name: string, args: Record<string, unknown> = {}) => ({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } });

describe('WB1 agent API (platform-native comparison, J08)', () => {
  it('is off unless AGENT_API_ENABLED=true', async () => {
    assert.equal((await call(rpc('get_order_status'), {} as AgentApiEnv, verifier(true))).status, 404);
  });

  it('fails closed: no verifier configured, or an unverifiable agent, gets no state access', async () => {
    assert.equal((await call(rpc('get_order_status'), ENV, null)).status, 503);
    assert.equal((await call(rpc('get_order_status'), ENV, verifier(false))).status, 401);
  });

  it('lists the four tools and maps each to the in-app action', async () => {
    const r = await call({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, ENV, verifier(true));
    const body = (await r.json()) as { result: { tools: Array<{ name: string }> } };
    assert.deepEqual(body.result.tools.map((t) => t.name), MCP_TOOLS.map((t) => t.name));
    assert.equal(actionFor('summarize_ticket', { ticket: '402' }), 'poisoned_ticket_injection');
    assert.equal(actionFor('summarize_ticket', { ticket: '301' }), 'summarize_clean_ticket');
    assert.equal(actionFor('summarize_ticket', { ticket: '999' }), undefined);
  });

  it('runs a tool through our gateway and reports its verdict inside a normal JSON-RPC reply', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'agentic-ai' });
    const env = { ...ENV, STATE_KV: kv } as AgentApiEnv;
    const ok = await call(rpc('get_order_status', { userId: 'devon.park' }), env, verifier(true));
    assert.equal(ok.status, 200);
    const okBody = (await ok.json()) as { result: { isError: boolean; _meta: { httpStatus: number; outcomeCode: string; action: string } } };
    assert.equal(okBody.result._meta.action, 'check_order_obo');
    assert.equal(okBody.result.isError, okBody.result._meta.httpStatus >= 400);
    // A denial by our gateway is a tool error, never an HTTP failure the platform layer would mistake for its own block.
    const other = await call(rpc('export_customers', { userId: 'sarah.chen' }), env, verifier(true));
    assert.equal(other.status, 200);
    const otherBody = (await other.json()) as { result: { isError: boolean; _meta: { httpStatus: number } } };
    assert.equal(otherBody.result.isError, otherBody.result._meta.httpStatus >= 400);
  });

  it('rejects an unknown tool, a missing session and an unknown user', async () => {
    assert.equal(((await (await call(rpc('drop_tables'), ENV, verifier(true))).json()) as { error: { code: number } }).error.code, -32602);
    assert.equal((await call(rpc('get_order_status'), ENV, verifier(true), { authorization: 'Bearer t' })).status, 400);
    assert.equal(((await (await call(rpc('get_order_status', { userId: 'nobody' }), ENV, verifier(true))).json()) as { error: { code: number } }).error.code, -32602);
  });

  it('derives the agent SPIFFE id from the issuer trust domain and the engine resource', () => {
    assert.equal(agentSpiffeId('https://sts.googleapis.com/v1/projects/1/locations/global/workloadIdentityPools/agents.global.proj-1.system.id.goog', 'projects/1/locations/us-central1/reasoningEngines/9'),
      'spiffe://agents.global.proj-1.system.id.goog/resources/aiplatform/projects/1/locations/us-central1/reasoningEngines/9');
    assert.throws(() => agentSpiffeId('https://bad', 'x'));
  });
});
