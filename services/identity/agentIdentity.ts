/**
 * Verifies the Agent Identity ID token of a Vertex AI Agent Runtime agent (same proof as Workbench 5, trimmed to one agent).
 * iss is the trust-domain STS pool URL, keys come from that issuer's own discovery document and JWKS, sub is the agent's
 * SPIFFE id and must be on the allow list. Token age is capped because the default token is certificate bound and a lab
 * behind Cloudflare and Cloud Run cannot enforce the binding.
 */
export interface VerifiedAgent { ok: boolean; spiffeId?: string; reason?: string }
interface Jwk { kid: string; n: string; e: string; kty: string }
export interface AgentVerifierOptions {
  audience: string;
  issuer: string;
  /** SPIFFE ids allowed to call. The id contains the engine id, so it changes on every redeploy. */
  allowedSpiffeIds: string[];
  fetchImpl?: typeof fetch;
  maxAgeSec?: number;
  skewSec?: number;
  now?: () => number;
}

const b64 = (s: string): Uint8Array<ArrayBuffer> => {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const JWKS_TTL_MS = 86_400_000;
const JWKS_REFETCH_MIN_MS = 60_000;

/** spiffe://<trust domain>/resources/aiplatform/<engine resource path> */
export function agentSpiffeId(issuer: string, engineResource: string): string {
  const trustDomain = issuer.split('/workloadIdentityPools/')[1];
  if (!trustDomain) throw new Error('AGENT_IDENTITY_ISSUER must be a workloadIdentityPools URL');
  return `spiffe://${trustDomain}/resources/aiplatform/${engineResource}`;
}

export class AgentIdentityVerifier {
  private keys: { at: number; jwks: Jwk[] } | null = null;
  private readonly o: Required<Omit<AgentVerifierOptions, 'fetchImpl' | 'now'>> & { fetchImpl: typeof fetch; now: () => number };
  constructor(opts: AgentVerifierOptions) {
    this.o = { maxAgeSec: 300, skewSec: 60, ...opts, now: opts.now ?? Date.now, fetchImpl: opts.fetchImpl ?? fetch };
  }
  private async loadJwks(): Promise<Jwk[]> {
    const { fetchImpl, issuer } = this.o;
    const disc = (await (await fetchImpl(`${issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(4000) })).json()) as { issuer?: string; jwks_uri?: string };
    if (disc.issuer !== issuer || !disc.jwks_uri) throw new Error('DISCOVERY_ISSUER_MISMATCH');
    if (new URL(disc.jwks_uri).origin !== new URL(issuer).origin) throw new Error('JWKS_ORIGIN_MISMATCH');
    const body = (await (await fetchImpl(disc.jwks_uri, { signal: AbortSignal.timeout(4000) })).json()) as { keys: Jwk[] };
    this.keys = { at: this.o.now(), jwks: body.keys };
    return body.keys;
  }
  private async findKey(kid: string | undefined): Promise<Jwk | undefined> {
    const fresh = this.keys && this.o.now() - this.keys.at < JWKS_TTL_MS;
    const hit = fresh ? this.keys!.jwks.find((k) => k.kid === kid) : undefined;
    if (hit) return hit;
    if (fresh && this.o.now() - this.keys!.at < JWKS_REFETCH_MIN_MS) return undefined;
    return (await this.loadJwks()).find((k) => k.kid === kid);
  }
  async verify(credential: string | undefined): Promise<VerifiedAgent> {
    if (!credential) return { ok: false, reason: 'NO_CREDENTIAL' };
    const [h, p, s] = credential.split('.');
    if (!h || !p || !s) return { ok: false, reason: 'MALFORMED' };
    try {
      const dec = new TextDecoder();
      const header = JSON.parse(dec.decode(b64(h))) as { kid?: string; alg?: string };
      const claims = JSON.parse(dec.decode(b64(p))) as { iss?: string; aud?: string | string[]; exp?: number; iat?: number; sub?: string };
      if (header.alg !== 'RS256') return { ok: false, reason: 'BAD_ALG' };
      if (claims.iss !== this.o.issuer) return { ok: false, reason: 'BAD_ISSUER' };
      const jwk = await this.findKey(header.kid);
      if (!jwk) return { ok: false, reason: 'UNKNOWN_KID' };
      const key = await crypto.subtle.importKey('jwk', jwk as JsonWebKey, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
      if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64(s), new TextEncoder().encode(`${h}.${p}`)))) return { ok: false, reason: 'BAD_SIGNATURE' };
      const nowSec = this.o.now() / 1000;
      const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
      if (!aud.includes(this.o.audience)) return { ok: false, reason: 'BAD_AUDIENCE' };
      if (typeof claims.exp !== 'number' || claims.exp + this.o.skewSec < nowSec) return { ok: false, reason: 'EXPIRED' };
      if (typeof claims.iat !== 'number' || claims.iat - this.o.skewSec > nowSec) return { ok: false, reason: 'BAD_IAT' };
      if (nowSec - claims.iat > this.o.maxAgeSec + this.o.skewSec) return { ok: false, reason: 'TOKEN_TOO_OLD' };
      const sub = String(claims.sub || '');
      return this.o.allowedSpiffeIds.includes(sub) ? { ok: true, spiffeId: sub } : { ok: false, reason: 'UNKNOWN_SPIFFE_ID' };
    } catch (e) {
      // Name and message only, never the credential: tells a JWKS fetch failure apart from a key import failure.
      console.warn(`agent-identity: verify error (${(e as Error)?.name}: ${String((e as Error)?.message).slice(0, 160)})`);
      return { ok: false, reason: 'VERIFY_ERROR' };
    }
  }
}
