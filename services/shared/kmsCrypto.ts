import { getGcpAccessToken, type GcpAuthEnv, tracedFetch } from '@c2pig/lab-runtime';

export interface EcPublicJwk {
  kty: 'EC';
  crv: 'P-256';
  alg: 'ES256';
  use: 'sig';
  kid: string;
  x: string;
  y: string;
}

export interface JwksDocument {
  keys: EcPublicJwk[];
}

export interface OboJwtClaims {
  iss: string;
  sub: string;
  act: { sub: string };
  aud: string;
  scope: string;
  jti: string;
  iat: number;
  exp: number;
}

export interface OboVerifyResult {
  valid: boolean;
  claims?: OboJwtClaims;
  kid?: string;
  error?: string;
}

export interface CaepSessionRevokedClaims {
  iss: string;
  jti: string;
  iat: number;
  aud: string;
  sub_id: {
    format: 'email';
    email: string;
  };
  events: {
    'https://schemas.openid.net/secevent/caep/event-type/session-revoked': {
      event_timestamp: number;
      initiating_entity: 'admin' | 'policy';
      reason_admin?: { en: string };
      session_id: string;
    };
  };
}

export interface SchemaAttestationClaims {
  iss: string;
  iat: number;
  serverId: string;
  toolName: string;
  pinnedSha256: string;
  registryVersion: string;
}

export interface KmsSignerEnv extends GcpAuthEnv {
  GCP_KMS_KEY_VERSION?: string;
  KMS_SANDBOX_FALLBACK?: string;
  KMS_FAIL_CLOSED?: string;
}

const ISSUER = 'https://kms.agentic-ai.0trust.dev';
const MCP_GATEWAY_AUDIENCE = 'https://zerotrust-mcp-gateway.internal';

function base64UrlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function base64UrlDecode(str: string): Uint8Array<ArrayBuffer> {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  return toBufferSource(new Uint8Array(Buffer.from(padded, 'base64')));
}

function encodeJsonPart(obj: unknown): string {
  return base64UrlEncode(new TextEncoder().encode(JSON.stringify(obj)));
}

/**
 * Canonical JSON serialization (sorted object keys recursively) for deterministic SHA-256 digests.
 */
export function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJsonStringify(v)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJsonStringify(v)}`).join(',')}}`;
}

/**
 * Computes a real SHA-256 digest via WebCrypto crypto.subtle.digest over canonical JSON.
 */
export async function computeCanonicalSha256(value: unknown): Promise<string> {
  const canonical = canonicalJsonStringify(value);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  return `sha256:${hex}`;
}

/**
 * Converts an ASN.1 DER ECDSA P-256 signature (returned by GCP Cloud KMS asymmetricSign)
 * into a 64-byte IEEE P1363 raw (r || s) signature required by JWS ES256 and WebCrypto.
 */
export function derToP1363(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error('INVALID_DER_SIGNATURE');
  }
  let offset = 2;
  if (der[1] & 0x80) {
    const lenBytes = der[1] & 0x7f;
    offset = 2 + lenBytes;
  }
  if (der[offset] !== 0x02) throw new Error('INVALID_DER_R_TAG');
  const rLen = der[offset + 1];
  const rStart = offset + 2;
  const rBytes = der.slice(rStart, rStart + rLen);
  offset = rStart + rLen;

  if (der[offset] !== 0x02) throw new Error('INVALID_DER_S_TAG');
  const sLen = der[offset + 1];
  const sStart = offset + 2;
  const sBytes = der.slice(sStart, sStart + sLen);

  const out = new Uint8Array(64);
  const rTrimmed = rBytes.length > 32 ? rBytes.slice(rBytes.length - 32) : rBytes;
  const sTrimmed = sBytes.length > 32 ? sBytes.slice(sBytes.length - 32) : sBytes;
  out.set(rTrimmed, 32 - rTrimmed.length);
  out.set(sTrimmed, 64 - sTrimmed.length);
  return out;
}

function pemToSpkiBytes(pem: string): Uint8Array<ArrayBuffer> {
  const body = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, '')
    .replace(/-----END PUBLIC KEY-----/g, '')
    .replace(/\s+/g, '');
  return toBufferSource(new Uint8Array(Buffer.from(body, 'base64')));
}

export class KmsCryptoService {
  private readonly env: KmsSignerEnv;
  private mode: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox' = 'ephemeral-p256-sandbox';
  private kid = 'kms-p256-sandbox-v1';
  private publicJwk: EcPublicJwk | null = null;
  private verifyKey: CryptoKey | null = null;
  private sandboxPrivateKey: CryptoKey | null = null;
  private initPromise: Promise<void> | null = null;

  constructor(env: KmsSignerEnv = {}) {
    this.env = env;
  }

  private async ensureInitialized(): Promise<void> {
    if (this.publicJwk && this.verifyKey) return;
    if (!this.initPromise) {
      this.initPromise = this.initialize().catch((err) => {
        this.initPromise = null;
        throw err;
      });
    }
    await this.initPromise;
  }

  private async initialize(): Promise<void> {
    const keyVersion = this.env.GCP_KMS_KEY_VERSION?.trim();
    const forceSandbox = this.env.KMS_SANDBOX_FALLBACK === 'true';

    let kmsError: string | undefined;
    if (keyVersion && !forceSandbox) {
      try {
        const token = await getGcpAccessToken(this.env);
        if (!token) {
          kmsError = 'GCP_KMS_NO_TOKEN';
        } else {
          const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${keyVersion}/publicKey`, {
            headers: { Authorization: `Bearer ${token}` },
            signal: AbortSignal.timeout(4000)
          });
          if (!res.ok) {
            kmsError = `GCP_KMS_HTTP_${res.status}`;
          } else {
            const body = (await res.json()) as { pem?: string; name?: string };
            if (!body.pem) {
              kmsError = 'GCP_KMS_EMPTY_PUBLIC_KEY';
            } else {
              const spki = pemToSpkiBytes(body.pem);
              const imported = await crypto.subtle.importKey(
                'spki',
                spki,
                { name: 'ECDSA', namedCurve: 'P-256' },
                true,
                ['verify']
              );
              const exported = await crypto.subtle.exportKey('jwk', imported);
              const shortKid = keyVersion.split('/').slice(-4).join(':');
              this.mode = 'gcp-cloud-kms';
              this.kid = shortKid;
              this.verifyKey = imported;
              this.publicJwk = {
                kty: 'EC',
                crv: 'P-256',
                alg: 'ES256',
                use: 'sig',
                kid: this.kid,
                x: exported.x || '',
                y: exported.y || ''
              };
              return;
            }
          }
        }
      } catch (err) {
        kmsError = err instanceof Error ? err.message : 'GCP_KMS_FETCH_ERROR';
      }
      if (this.env.KMS_FAIL_CLOSED === 'true') {
        throw new Error(`KMS_INIT_FAILED:agentic-ai:${kmsError ?? 'unknown'}`);
      }
    }

    // Real ECDSA P-256 cryptographic keypair for offline / CI / sandbox execution
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const exported = await crypto.subtle.exportKey('jwk', pair.publicKey);
    const thumbHash = await computeCanonicalSha256({ crv: exported.crv, kty: exported.kty, x: exported.x, y: exported.y });
    this.mode = 'ephemeral-p256-sandbox';
    this.kid = `kms-p256-${thumbHash.slice(7, 19)}`;
    this.sandboxPrivateKey = pair.privateKey;
    this.verifyKey = pair.publicKey;
    this.publicJwk = {
      kty: 'EC',
      crv: 'P-256',
      alg: 'ES256',
      use: 'sig',
      kid: this.kid,
      x: exported.x || '',
      y: exported.y || ''
    };
  }

  async getMode(): Promise<'gcp-cloud-kms' | 'ephemeral-p256-sandbox'> {
    await this.ensureInitialized();
    return this.mode;
  }

  async getKid(): Promise<string> {
    await this.ensureInitialized();
    return this.kid;
  }

  async getJwks(): Promise<JwksDocument> {
    await this.ensureInitialized();
    return { keys: [this.publicJwk!] };
  }

  private async signBytes(signingInput: Uint8Array): Promise<Uint8Array> {
    await this.ensureInitialized();
    const inputBuf = toBufferSource(signingInput);

    if (this.mode === 'gcp-cloud-kms' && this.env.GCP_KMS_KEY_VERSION) {
      const token = await getGcpAccessToken(this.env);
      if (token) {
        const digest = await crypto.subtle.digest('SHA-256', inputBuf);
        const res = await tracedFetch('kms',
          `https://cloudkms.googleapis.com/v1/${this.env.GCP_KMS_KEY_VERSION}:asymmetricSign`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${token}`,
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({
              digest: { sha256: Buffer.from(digest).toString('base64') }
            }),
            signal: AbortSignal.timeout(4000)
          }
        );
        if (res.ok) {
          const data = (await res.json()) as { signature?: string };
          if (data.signature) {
            const der = new Uint8Array(Buffer.from(data.signature, 'base64'));
            return derToP1363(der);
          }
        }
      }
      throw new Error('GCP_KMS_ASYMMETRIC_SIGN_FAILED');
    }

    const sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      this.sandboxPrivateKey!,
      inputBuf
    );
    return new Uint8Array(sig);
  }

  private async signJwt(typ: string, payload: Record<string, unknown>): Promise<string> {
    await this.ensureInitialized();
    const header = { alg: 'ES256', typ, kid: this.kid };
    const encodedHeader = encodeJsonPart(header);
    const encodedPayload = encodeJsonPart(payload);
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const signature = await this.signBytes(new TextEncoder().encode(signingInput));
    return `${signingInput}.${base64UrlEncode(signature)}`;
  }

  private async verifyJwtInternal<T>(
    token: string,
    externalJwks?: JwksDocument
  ): Promise<{ valid: boolean; payload?: T; kid?: string; error?: string }> {
    await this.ensureInitialized();
    const parts = token.split('.');
    if (parts.length !== 3) {
      return { valid: false, error: 'MALFORMED_JWT' };
    }
    const [encodedHeader, encodedPayload, encodedSig] = parts;
    try {
      const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(encodedHeader))) as {
        alg?: string;
        kid?: string;
      };
      if (header.alg !== 'ES256') {
        return { valid: false, error: 'UNSUPPORTED_JWT_ALG' };
      }

      let keyToUse = this.verifyKey!;
      if (externalJwks) {
        const matched = externalJwks.keys.find((k) => !header.kid || k.kid === header.kid);
        if (!matched) {
          return { valid: false, error: 'UNKNOWN_JWKS_KID' };
        }
        keyToUse = await crypto.subtle.importKey(
          'jwk',
          matched,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify']
        );
      }

      const signingInput = new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`);
      const sigBytes = base64UrlDecode(encodedSig);
      const verified = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        keyToUse,
        sigBytes,
        signingInput
      );
      if (!verified) {
        return { valid: false, error: 'INVALID_ES256_SIGNATURE' };
      }

      const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(encodedPayload))) as T;
      return { valid: true, payload, kid: header.kid };
    } catch {
      return { valid: false, error: 'JWT_PARSE_OR_VERIFY_ERROR' };
    }
  }

  async signOboJwt(input: {
    sub: string;
    actSub: string;
    scope: string;
    ttlSeconds?: number;
    jti?: string;
  }): Promise<{ jwt: string; claims: OboJwtClaims; kid: string }> {
    await this.ensureInitialized();
    const now = Math.floor(Date.now() / 1000);
    const claims: OboJwtClaims = {
      iss: ISSUER,
      sub: input.sub,
      act: { sub: input.actSub },
      aud: MCP_GATEWAY_AUDIENCE,
      scope: input.scope,
      jti: input.jti || `obo_${crypto.randomUUID().slice(0, 12)}`,
      iat: now,
      exp: now + (input.ttlSeconds ?? 300)
    };
    const jwt = await this.signJwt('JWT', claims as unknown as Record<string, unknown>);
    return { jwt, claims, kid: this.kid };
  }

  async verifyOboJwt(jwt: string, externalJwks?: JwksDocument): Promise<OboVerifyResult> {
    const res = await this.verifyJwtInternal<OboJwtClaims>(jwt, externalJwks);
    if (!res.valid || !res.payload) {
      return { valid: false, error: res.error || 'INVALID_OBO_TOKEN' };
    }
    const claims = res.payload;
    const now = Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== 'number' || claims.exp < now) {
      return { valid: false, error: 'OBO_TOKEN_EXPIRED' };
    }
    if (claims.aud !== MCP_GATEWAY_AUDIENCE) {
      return { valid: false, error: 'INVALID_OBO_AUDIENCE' };
    }
    if (!claims.sub || !claims.act?.sub || !claims.scope) {
      return { valid: false, error: 'MISSING_OBO_CLAIMS' };
    }
    return { valid: true, claims, kid: res.kid };
  }

  async signCaepSessionRevokedSet(input: {
    email: string;
    sessionId: string;
    reason?: string;
  }): Promise<{ setJwt: string; claims: CaepSessionRevokedClaims; kid: string }> {
    await this.ensureInitialized();
    const now = Math.floor(Date.now() / 1000);
    const claims: CaepSessionRevokedClaims = {
      iss: ISSUER,
      jti: `caep_${crypto.randomUUID().slice(0, 12)}`,
      iat: now,
      aud: MCP_GATEWAY_AUDIENCE,
      sub_id: {
        format: 'email',
        email: input.email
      },
      events: {
        'https://schemas.openid.net/secevent/caep/event-type/session-revoked': {
          event_timestamp: now,
          initiating_entity: 'admin',
          reason_admin: {
            en: input.reason || 'Level 2 Scoped CAEP Session Revocation triggered from AI SecOps Console'
          },
          session_id: input.sessionId
        }
      }
    };
    const setJwt = await this.signJwt('secevent+jwt', claims as unknown as Record<string, unknown>);
    return { setJwt, claims, kid: this.kid };
  }

  async verifyCaepSet(
    setJwt: string,
    externalJwks?: JwksDocument
  ): Promise<{ valid: boolean; claims?: CaepSessionRevokedClaims; kid?: string; error?: string }> {
    const res = await this.verifyJwtInternal<CaepSessionRevokedClaims>(setJwt, externalJwks);
    if (!res.valid || !res.payload) {
      return { valid: false, error: res.error || 'INVALID_CAEP_SET' };
    }
    const event = res.payload.events?.['https://schemas.openid.net/secevent/caep/event-type/session-revoked'];
    if (!event || !res.payload.sub_id?.email) {
      return { valid: false, error: 'MISSING_CAEP_SESSION_REVOKED_EVENT' };
    }
    return { valid: true, claims: res.payload, kid: res.kid };
  }

  async signSchemaAttestation(input: {
    serverId: string;
    toolName: string;
    pinnedSha256: string;
  }): Promise<{ jws: string; claims: SchemaAttestationClaims; kid: string }> {
    await this.ensureInitialized();
    const claims: SchemaAttestationClaims = {
      iss: ISSUER,
      iat: Math.floor(Date.now() / 1000),
      serverId: input.serverId,
      toolName: input.toolName,
      pinnedSha256: input.pinnedSha256,
      registryVersion: '1.5.0'
    };
    const jws = await this.signJwt('mcp-attest+jwt', claims as unknown as Record<string, unknown>);
    return { jws, claims, kid: this.kid };
  }

  async verifySchemaAttestation(
    jws: string,
    externalJwks?: JwksDocument
  ): Promise<{ valid: boolean; claims?: SchemaAttestationClaims; kid?: string; error?: string }> {
    const res = await this.verifyJwtInternal<SchemaAttestationClaims>(jws, externalJwks);
    if (!res.valid || !res.payload?.pinnedSha256) {
      return { valid: false, error: res.error || 'INVALID_ATTESTATION' };
    }
    return { valid: true, claims: res.payload, kid: res.kid };
  }
}

let defaultKmsInstance: KmsCryptoService | null = null;

export function getSharedKmsCrypto(env: KmsSignerEnv = {}): KmsCryptoService {
  if (!defaultKmsInstance) {
    defaultKmsInstance = new KmsCryptoService(env);
  }
  return defaultKmsInstance;
}
