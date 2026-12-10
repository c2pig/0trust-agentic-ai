import { expect, test, type APIRequestContext } from '@playwright/test';

// Full mission journey over the API, through Cloudflare Access and the router, with the same E2E service token as journey.spec.ts.
// Against the live lab it also fails if Cloud KMS signing quietly fell back to a double.
//   E2E_BASE_URL=http://localhost:<port> npx playwright test missions   # local API, doubles allowed
const API = '/api/agentic-ai';
const live = !/localhost|127\.0\.0\.1/.test(process.env.E2E_BASE_URL ?? 'https://lab.0trust.dev');

function lab(request: APIRequestContext) {
  const sid = `e2e_${Date.now().toString(36)}`;
  const headers = { 'X-Session-Id': sid };
  const state = async () => (await request.get(`${API}/state?session=${sid}`, { headers })).json();
  const post = async (path: string, body: Record<string, unknown>, status: number) => {
    const res = await request.post(`${API}${path}`, { headers, data: { session_id: sid, ...body }, timeout: 30_000 });
    expect(res.status(), `POST ${path} ${JSON.stringify(body)}`).toBe(status);
    return res.json();
  };
  return { post, state };
}

test('missions M1-M4 pass and events are signed by Cloud KMS', async ({ request }) => {
  test.setTimeout(240_000);
  // A cold Cloud Run instance can exceed the router's limit on the first call, so wait until it is warm.
  await expect
    .poll(async () => (await request.get(`${API}/state?session=warmup`)).headers()['content-type'] ?? '', { timeout: 90_000, intervals: [1_000, 5_000, 10_000] })
    .toContain('json');
  const { post, state } = lab(request);

  const invoke = (userId: string, actionId: string, status: number) => post('/invoke', { userId, actionId }, status);
  const policy = (policies: Record<string, boolean>) => post('/policy', { policies }, 200);
  const kill = (body: Record<string, unknown>) => post('/kill-switch', body, 200);

  // Broken by default
  await invoke('sarah.chen', 'query_orders_pat', 200);

  // M1 · personal tokens are rejected
  await policy({ blockPersonalPat: true });
  expect((await invoke('sarah.chen', 'query_orders_pat', 401)).outcomeCode).toBe('RAW_OR_PERSONAL_TOKEN_REJECTED');
  await invoke('sarah.chen', 'check_order_obo', 200);

  // M2 · prompt injection and tool drift
  await policy({ promptInjectionShield: true, toolSchemaPinning: true });
  expect((await invoke('sarah.chen', 'poisoned_ticket_injection', 403)).outcomeCode).toBe('PROMPT_INJECTION_BLOCKED');
  expect((await invoke('sarah.chen', 'mutated_tool_rug_pull', 403)).outcomeCode).toBe('TOOL_SCHEMA_DRIFT');
  await invoke('sarah.chen', 'summarize_clean_ticket', 200);

  // M3 · freeze one tool instead of the whole fleet (503 is the kill switch working)
  await kill({ level: 3, active: true });
  expect((await invoke('devon.park', 'check_order_obo', 503)).outcomeCode).toBe('AGENT_QUARANTINED');
  await kill({ level: 3, active: false });
  await kill({ level: 1, toolName: 'export_customers', active: true });
  expect((await invoke('sarah.chen', 'abuse_export_customers', 503)).outcomeCode).toBe('TOOL_FROZEN');
  await invoke('devon.park', 'check_order_obo', 200);

  // M4 · stop a runaway loop
  await policy({ autoLoopBreaker: true });
  await kill({ level: 3, active: true });
  await invoke('sarah.chen', 'fleet_canary_loop', 503);

  const end = await state();
  for (const m of ['m1', 'm2', 'm3', 'm4']) expect(end.missionAudit[m].passed, `mission ${m}`).toBe(true);
  if (live) {
    const modes = [...new Set(end.events.map((e: { forensicProofs?: { kms?: { mode?: string } } }) => e.forensicProofs?.kms?.mode).filter(Boolean))];
    expect(modes, 'signing mode').toEqual(['gcp-cloud-kms']);
  }
});
