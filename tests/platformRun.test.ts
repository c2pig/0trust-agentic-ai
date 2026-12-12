import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { onRequestPost, sanitizeRows } from '../server/routes/platform-run.ts';
import type { AgentRuntimeEnv } from '../services/agent-runtime/orchestrator.ts';

const req = () => new Request('https://x.example/api/agentic-ai/platform-run', { method: 'POST', headers: { 'content-type': 'application/json', 'x-session-id': 's1' }, body: JSON.stringify({ session_id: 's1' }) });

describe('WB1 platform-run route (J08)', () => {
  it('reports enabled:false and never calls the agent when the comparison is not configured', async () => {
    let called = 0;
    const res = await onRequestPost({ request: req(), env: {} as AgentRuntimeEnv, fetchImpl: (async () => { called++; return new Response('{}'); }) as typeof fetch });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { enabled: false, rows: [] });
    assert.equal(called, 0);
  });

  it('keeps only well-formed rows from the untrusted agent output', () => {
    const rows = sanitizeRows([
      { call: 'Poisoned ticket 402', tool: 'summarize_ticket', platform: 'allow', ours: 'deny', outcome: 'PROMPT_INJECTION_BLOCKED' },
      { call: 'x'.repeat(500), tool: 't', platform: 'weird', ours: 'maybe', outcome: '<script>alert(1)</script>' },
      null
    ]);
    assert.equal(rows.length, 3);
    assert.equal(rows[0].ours, 'deny');
    assert.equal(rows[1].call.length, 80);
    assert.equal(rows[1].platform, 'allow');
    assert.equal(rows[1].ours, null);
    assert.equal(rows[1].outcome, 'scriptalert1script');
    assert.equal(sanitizeRows('nope').length, 0);
  });
});
