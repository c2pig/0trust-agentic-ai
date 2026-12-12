import test from 'node:test';
import assert from 'node:assert/strict';
import { buildDecisionEvent, emitDecisionEvent } from '../services/telemetry/decisionEvent.ts';

const base = { type: 'agent.invoke', system: 'agentic-ai', action: 'invoke', sessionId: 's1', traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01' };

test('409 is a deny with warn severity and the trace id', () => {
  const e = buildDecisionEvent({ ...base, httpStatus: 409, outcomeCode: 'EVIDENCE_DRIFT_MISMATCH' });
  assert.equal(e.decision, 'deny');
  assert.equal(e.severity, 'warn');
  assert.equal(e.trace_id, '0af7651916cd43dd8448eb211c80319c');
});

test('emits one JSON line only on Cloud Run and carries no extra fields', () => {
  const lines: string[] = [];
  const e = buildDecisionEvent({ ...base, httpStatus: 200, outcomeCode: 'ADMITTED' });
  emitDecisionEvent(e, {}, (l) => lines.push(l));
  assert.equal(lines.length, 0);
  emitDecisionEvent(e, { K_SERVICE: 'x' }, (l) => lines.push(l));
  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.afi_event.schema, 'afi.event/v1');
  assert.equal(parsed.afi_event.decision, 'allow');
});

test('exports one OTLP log to Grafana when configured, never throws when the export fails', async () => {
  const calls: { url: string; init: RequestInit }[] = [];
  const e = buildDecisionEvent({ ...base, httpStatus: 409, outcomeCode: 'X' });
  await emitDecisionEvent(e, { K_SERVICE: 'x', OTLP_ENDPOINT: 'https://otlp.example/otlp/', OTLP_AUTH_HEADER: 'Basic abc' }, () => {}, (async (url: string, init: RequestInit) => { calls.push({ url, init }); return new Response('{}'); }) as unknown as typeof fetch);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://otlp.example/otlp/v1/logs');
  const body = JSON.parse(String(calls[0].init.body));
  const rec = body.resourceLogs[0].scopeLogs[0].logRecords[0];
  assert.equal(JSON.parse(rec.body.stringValue).schema, 'afi.event/v1');
  assert.equal((calls[0].init.headers as Record<string, string>).Authorization, 'Basic abc');
  await emitDecisionEvent(e, { K_SERVICE: 'x', OTLP_ENDPOINT: 'https://otlp.example/otlp' }, () => {}, (async () => { throw new Error('boom'); }) as unknown as typeof fetch);
  const none: string[] = [];
  await emitDecisionEvent(e, { K_SERVICE: 'x' }, (l) => none.push(l), (async () => { throw new Error('should not be called'); }) as unknown as typeof fetch);
  assert.equal(none.length, 1);
});

test('tool call event carries agent, tool, hop and the verdict, and no payload fields', async () => {
  const { buildToolCallEvent } = await import('../services/telemetry/decisionEvent.ts');
  const e = buildToolCallEvent({ sessionId: 's1', traceparent: base.traceparent, httpStatus: 409, outcomeCode: 'TOOL_SCHEMA_DRIFT', agentId: 'spiffe://fincore.internal/agent/fincore-assistant', actorUser: 'sarah-chen', tool: 'export_customers', serverId: 'fincore-erp-mcp', hop: 3, tokenType: 'OBO_JWT', schemaMatch: false, dlpTriggered: false, loopBreaker: false, latencyMs: 12 });
  assert.equal(e.type, 'tool.call');
  assert.equal(e.decision, 'deny');
  assert.equal(e.tool, 'export_customers');
  assert.equal(e.hop, 3);
  assert.equal(e.schema_match, false);
  assert.ok(!('prompt' in e) && !('token' in e));
});

test('agent content keeps prompts and customer data, strips only credentials, and honours the off switch', async () => {
  const { buildAgentContent, exportAgentContent } = await import('../services/telemetry/decisionEvent.ts');
  const c = buildAgentContent({ sessionId: 's1', traceparent: base.traceparent, actorUser: 'sarah-chen', action: 'custom_chat_prompt', httpStatus: 200, outcomeCode: 'OK', prompt: 'Email jane@fincore.example the order. Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123', response: 'Done for CUST-1001', toolResult: { token: 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.c2lnbmF0dXJl' } });
  assert.match(c.prompt, /jane@fincore\.example/);
  assert.match(c.prompt, /Bearer \[token\]/);
  assert.match(c.response, /CUST-1001/);
  assert.match(String(c.tool_result), /\[jwt\]/);
  const calls: string[] = [];
  const f = (async (u: string) => { calls.push(u); return new Response('{}'); }) as unknown as typeof fetch;
  await exportAgentContent(c, { K_SERVICE: 'x', OTLP_ENDPOINT: 'https://o.example/otlp', AGENT_CONTENT_CAPTURE: 'off' }, f);
  assert.equal(calls.length, 0);
  await exportAgentContent(c, { K_SERVICE: 'x', OTLP_ENDPOINT: 'https://o.example/otlp' }, f);
  assert.equal(calls.length, 1);
});
