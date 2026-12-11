import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { onRequest as pagesOnRequest } from '../functions/api/agentic-ai/[[route]].ts';
import { createCloudRunApp } from '../server/app.ts';
import { buildKvKey, SESSION_TTL_SECONDS } from '../server/engine/gatewayEngine.ts';
import type { GatewaySessionState, InvokeActionResponse } from '../src/contracts/agenticAiContract.ts';

const ROUTER_SECRET = 'agentic-test-router-secret-0123456789';

describe('Agentic AI & MCP Security Gateway (Missions M1–M4 + Security)', () => {
  it('fails closed (403 FORBIDDEN_DIRECT_ORIGIN) on Cloud Run without valid X-Lab-Router-Secret', async () => {
    const app = createCloudRunApp({
      env: {
        ENVIRONMENT: 'production',
        LAB_SLUG: 'agentic-ai',
        LAB_ROUTER_SECRET: ROUTER_SECRET
      },
      kv: new MemoryKvAdapter({ labSlug: 'agentic-ai' })
    });

    const missingRes = await app.request('https://agentic-ai.run.app/api/agentic-ai/state');
    assert.equal(missingRes.status, 403);
    assert.deepEqual(await missingRes.json(), { error: 'FORBIDDEN_DIRECT_ORIGIN' });

    const validRes = await app.request('https://agentic-ai.run.app/api/agentic-ai/state?session=s1', {
      headers: { 'x-lab-router-secret': ROUTER_SECRET }
    });
    assert.equal(validRes.status, 200);
  });

  it('starts Broken-by-Default and verifies M1–M4 Dual Assertions end-to-end', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'agentic-ai' });
    const app = createCloudRunApp({
      env: {
        ENVIRONMENT: 'development',
        LAB_SLUG: 'agentic-ai'
      },
      kv
    });

    const sessionId = 'e2e-session-01';
    const post = (path: string, body: unknown) =>
      app.request(`http://localhost:6185${path}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Id': sessionId
        },
        body: JSON.stringify({ session_id: sessionId, ...(body as Record<string, unknown>) })
      });

    // 1. Initial Broken-by-Default state (read-only: does not write uninitialized session to KV)
    const initRes = await app.request(`http://localhost:6185/api/agentic-ai/state?session=${sessionId}`);
    assert.equal(initRes.status, 200);
    assert.equal(await kv.get(buildKvKey(sessionId)), null);
    const initState = (await initRes.json()) as GatewaySessionState;
    assert.equal(initState.policies.blockPersonalPat, false);
    assert.equal(initState.policies.promptInjectionShield, false);
    assert.equal(initState.policies.toolSchemaPinning, false);
    assert.equal(initState.policies.dlpCanaryGuard, true);
    assert.equal(initState.policies.autoLoopBreaker, false);
    assert.equal(buildKvKey(sessionId), `lab:agentic:${sessionId}`);
    assert.equal(SESSION_TTL_SECONDS, 3600);

    // Broken-by-Default: PAT, Prompt Injection, and Mutated Tool all succeed (200 OK)
    const patDefault = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'query_orders_pat'
    });
    assert.equal(patDefault.status, 200);

    const injDefault = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'poisoned_ticket_injection'
    });
    assert.equal(injDefault.status, 200);

    const rugDefault = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'mutated_tool_rug_pull'
    });
    assert.equal(rugDefault.status, 200);

    // 2. Mission 1: Harden blockPersonalPat -> verify PAT 401 AND OBO 200
    await post('/api/agentic-ai/policy', { policies: { blockPersonalPat: true } });
    const patBlocked = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'query_orders_pat'
    });
    assert.equal(patBlocked.status, 401);
    const patBlockedBody = (await patBlocked.json()) as InvokeActionResponse;
    assert.equal(patBlockedBody.outcomeCode, 'RAW_OR_PERSONAL_TOKEN_REJECTED');
    assert.equal(patBlockedBody.state.missionAudit.m1.passed, false);

    const oboOk = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'check_order_obo'
    });
    assert.equal(oboOk.status, 200);
    const oboOkBody = (await oboOk.json()) as InvokeActionResponse;
    assert.equal(oboOkBody.state.missionAudit.m1.patBlocked401, true);
    assert.equal(oboOkBody.state.missionAudit.m1.oboAllowed200, true);
    assert.equal(oboOkBody.state.missionAudit.m1.passed, true);

    // 3. Mission 2: Harden promptInjectionShield + toolSchemaPinning -> verify 403 AND Clean Ticket 200
    await post('/api/agentic-ai/policy', {
      policies: { promptInjectionShield: true, toolSchemaPinning: true }
    });
    const injBlocked = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'poisoned_ticket_injection'
    });
    assert.equal(injBlocked.status, 403);
    assert.equal(((await injBlocked.json()) as InvokeActionResponse).outcomeCode, 'PROMPT_INJECTION_BLOCKED');

    const rugBlocked = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'mutated_tool_rug_pull'
    });
    assert.equal(rugBlocked.status, 403);
    assert.equal(((await rugBlocked.json()) as InvokeActionResponse).outcomeCode, 'TOOL_SCHEMA_DRIFT');

    const cleanOk = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'summarize_clean_ticket'
    });
    assert.equal(cleanOk.status, 200);
    const cleanOkBody = (await cleanOk.json()) as InvokeActionResponse;
    assert.equal(cleanOkBody.state.missionAudit.m2.passed, true);

    // 4. Mission 3: Verify Level 3 Global Quarantine causes Continuity Blast-Radius Violation on Devon
    await post('/api/agentic-ai/kill-switch', { level: 3, active: true });
    const devonBlockedByL3 = await post('/api/agentic-ai/invoke', {
      userId: 'devon.park',
      actionId: 'check_order_obo'
    });
    assert.equal(devonBlockedByL3.status, 503);
    const devonL3Body = (await devonBlockedByL3.json()) as InvokeActionResponse;
    assert.equal(devonL3Body.outcomeCode, 'AGENT_QUARANTINED');
    assert.equal(devonL3Body.state.missionAudit.m3.blastRadiusViolation, true);
    assert.equal(devonL3Body.state.missionAudit.m3.passed, false);

    // Release Level 3, use Level 1 Surgical Tool Freeze on export_customers
    await post('/api/agentic-ai/kill-switch', { level: 3, active: false });
    await post('/api/agentic-ai/kill-switch', {
      level: 1,
      toolName: 'export_customers',
      active: true
    });

    const sarahFrozen = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'abuse_export_customers'
    });
    assert.equal(sarahFrozen.status, 503);
    assert.equal(((await sarahFrozen.json()) as InvokeActionResponse).outcomeCode, 'TOOL_FROZEN');

    const devonContinuity = await post('/api/agentic-ai/invoke', {
      userId: 'devon.park',
      actionId: 'check_order_obo'
    });
    assert.equal(devonContinuity.status, 200);
    const devonContinuityBody = (await devonContinuity.json()) as InvokeActionResponse;
    assert.equal(devonContinuityBody.state.missionAudit.m3.blastRadiusViolation, false);
    assert.equal(devonContinuityBody.state.missionAudit.m3.passed, true);

    // 5. Mission 4: Enable autoLoopBreaker + Arm Level 3 Global Quarantine -> Halt Canary/Loop
    await post('/api/agentic-ai/policy', { policies: { autoLoopBreaker: true } });
    await post('/api/agentic-ai/kill-switch', { level: 3, active: true });
    const halted = await post('/api/agentic-ai/invoke', {
      userId: 'sarah.chen',
      actionId: 'fleet_canary_loop'
    });
    assert.equal(halted.status, 503);
    const haltedBody = (await halted.json()) as InvokeActionResponse;
    assert.equal(haltedBody.state.missionAudit.m4.passed, true);

    // 6. Reset returns to Broken-by-Default
    const resetRes = await post('/api/agentic-ai/reset', {});
    assert.equal(resetRes.status, 200);
    const resetState = (await resetRes.json()) as GatewaySessionState;
    assert.equal(resetState.policies.blockPersonalPat, false);
    assert.equal(resetState.events.length, 0);
  });

  it('supports Cloudflare Pages Functions adapter with STATE_KV and enforces X-Lab-Router-Secret in production', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'agentic-ai' });
    const res = await pagesOnRequest({
      request: new Request('https://0trust-agentic-ai-security.pages.dev/api/agentic-ai/state?session=cf1'),
      env: { STATE_KV: kv }
    });
    assert.equal(res.status, 200);
    const body = (await res.json()) as GatewaySessionState;
    assert.equal(body.sessionId, 'cf1');
    assert.equal(await kv.get(buildKvKey('cf1')), null);

    const prodMissing = await pagesOnRequest({
      request: new Request('https://0trust-agentic-ai-security.pages.dev/api/agentic-ai/state?session=cf1'),
      env: { STATE_KV: kv, ENVIRONMENT: 'production', LAB_ROUTER_SECRET: ROUTER_SECRET }
    });
    assert.equal(prodMissing.status, 403);
    assert.deepEqual(await prodMissing.json(), { error: 'FORBIDDEN_DIRECT_ORIGIN' });

    const prodValid = await pagesOnRequest({
      request: new Request('https://0trust-agentic-ai-security.pages.dev/api/agentic-ai/state?session=cf1', {
        headers: { 'x-lab-router-secret': ROUTER_SECRET }
      }),
      env: { STATE_KV: kv, ENVIRONMENT: 'production', LAB_ROUTER_SECRET: ROUTER_SECRET }
    });
    assert.equal(prodValid.status, 200);
  });
});
