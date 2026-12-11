import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { createCloudRunApp } from '../server/app.ts';

const KEY = 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1';

describe('Cloud KMS configuration', () => {
  it('signs with Cloud KMS when GCP_KMS_KEY_VERSION is set on the service', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const realFetch = globalThis.fetch;
    const calls: string[] = [];
    // Stand-in for the metadata server and the two Cloud KMS endpoints.
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      calls.push(url);
      if (url.includes('metadata.google.internal')) return Response.json({ access_token: 'test-token', expires_in: 3600 });
      if (url.endsWith('/publicKey')) return Response.json({ pem: publicKey.export({ type: 'spki', format: 'pem' }) });
      if (url.endsWith(':asymmetricSign')) {
        const digest = Buffer.from(JSON.parse(String(init?.body)).digest.sha256, 'base64');
        // Cloud KMS signs a precomputed digest; the caller only needs a well-formed DER signature here.
        return Response.json({ signature: sign('sha256', digest, privateKey).toString('base64') });
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;
    process.env.GCP_KMS_KEY_VERSION = KEY;
    try {
      // No `env` option: the app must read the process environment, as it does on Cloud Run.
      const app = createCloudRunApp({ kv: new MemoryKvAdapter({ labSlug: 'agentic-ai' }) });
      const res = await app.request('http://localhost/api/agentic-ai/invoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': 'kms-env' },
        body: JSON.stringify({ session_id: 'kms-env', userId: 'sarah.chen', actionId: 'check_order_obo' })
      });
      const body = (await res.json()) as { state: { events: Array<{ forensicProofs?: { kms?: { mode?: string } } }> } };
      assert.ok(calls.some((u) => u.includes(`${KEY}:asymmetricSign`)), 'Cloud KMS was asked to sign');
      assert.equal(body.state.events[0].forensicProofs?.kms?.mode, 'gcp-cloud-kms');
    } finally {
      globalThis.fetch = realFetch;
      delete process.env.GCP_KMS_KEY_VERSION;
    }
  });
});
