import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AgentIdentityVerifier } from '../services/identity/agentIdentity.ts';

describe('AgentIdentityVerifier defaults', () => {
  it('falls back to global fetch and Date.now when options are explicitly undefined', async () => {
    const orig = globalThis.fetch;
    let used = false;
    globalThis.fetch = (async () => {
      used = true;
      throw new Error('network blocked in test');
    }) as typeof fetch;
    try {
      const v = new AgentIdentityVerifier({ issuer: 'https://sts.example/workloadIdentityPools/p', audience: 'a', allowedSpiffeIds: [], fetchImpl: undefined, now: undefined });
      const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k' })).toString('base64url');
      const p = Buffer.from(JSON.stringify({ iss: 'https://sts.example/workloadIdentityPools/p' })).toString('base64url');
      const r = await v.verify(`${h}.${p}.sig`);
      assert.equal(r.reason, 'VERIFY_ERROR');
      assert.equal(used, true, 'global fetch was used, not an undefined fetchImpl');
    } finally {
      globalThis.fetch = orig;
    }
  });
});
