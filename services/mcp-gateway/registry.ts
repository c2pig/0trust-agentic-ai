import type { StateStore } from '@c2pig/lab-runtime';
import type { AgentUserId, McpToolName } from '../../src/contracts/agenticAiContract.ts';
import { CANONICAL_ERP_MCP_TOOLS } from '../mcp-erp-server/tools.ts';
import {
  computeCanonicalSha256,
  type CaepSessionRevokedClaims,
  type KmsCryptoService
} from '../shared/kmsCrypto.ts';

export const MCP_REGISTRY_PREFIX = 'mcp_registry:';
export const CAEP_REVOCATIONS_PREFIX = 'caep_revocations:';
const REGISTRY_TTL_SECONDS = 3600;

export interface McpRegistryEntry {
  serverId: string;
  endpointUrl: string;
  toolName: McpToolName;
  pinnedSha256: string;
  attestationJws: string;
  kmsKid: string;
  attestedAt: string;
}

export interface CaepRevocationRecord {
  sessionId: string;
  userId: AgentUserId;
  email: string;
  setJwt: string;
  claims: CaepSessionRevokedClaims;
  kmsKid: string;
  revokedAt: string;
}

export class McpRegistryStore {
  private readonly store?: StateStore;
  private readonly kms: KmsCryptoService;
  private readonly memoryRegistry = new Map<string, McpRegistryEntry>();
  private readonly memoryCaep = new Map<string, CaepRevocationRecord>();
  private bootstrapped = false;

  constructor(kms: KmsCryptoService, store?: StateStore) {
    this.kms = kms;
    this.store = store;
  }

  async ensureBootstrapped(erpEndpointUrl = 'https://zerotrust-mcp-erp-server.internal'): Promise<void> {
    if (this.bootstrapped) return;
    const tools = Object.values(CANONICAL_ERP_MCP_TOOLS);
    for (const tool of tools) {
      const pinnedSha256 = await computeCanonicalSha256(tool);
      const { jws, kid } = await this.kms.signSchemaAttestation({
        serverId: 'fincore-erp-mcp',
        toolName: tool.name,
        pinnedSha256
      });
      const entry: McpRegistryEntry = {
        serverId: 'fincore-erp-mcp',
        endpointUrl: erpEndpointUrl,
        toolName: tool.name,
        pinnedSha256,
        attestationJws: jws,
        kmsKid: kid,
        attestedAt: new Date().toISOString()
      };
      const key = `${MCP_REGISTRY_PREFIX}fincore-erp-mcp:${tool.name}`;
      this.memoryRegistry.set(key, entry);
      if (this.store) {
        await this.store.put(key, JSON.stringify(entry), { expirationTtl: REGISTRY_TTL_SECONDS });
      }
    }
    this.bootstrapped = true;
  }

  async isServerRegistered(serverId: string): Promise<boolean> {
    await this.ensureBootstrapped();
    return serverId === 'fincore-erp-mcp';
  }

  async getToolAttestation(serverId: string, toolName: McpToolName): Promise<McpRegistryEntry | null> {
    await this.ensureBootstrapped();
    const key = `${MCP_REGISTRY_PREFIX}${serverId}:${toolName}`;
    if (this.store) {
      const raw = await this.store.get(key);
      if (raw) {
        try {
          return JSON.parse(raw) as McpRegistryEntry;
        } catch {
          // fall through to memory
        }
      }
    }
    return this.memoryRegistry.get(key) ?? null;
  }

  async listEntries(): Promise<McpRegistryEntry[]> {
    await this.ensureBootstrapped();
    return Array.from(this.memoryRegistry.values());
  }

  async recordCaepRevocation(input: {
    sessionId: string;
    userId: AgentUserId;
    email: string;
    reason?: string;
  }): Promise<CaepRevocationRecord> {
    const { setJwt, claims, kid } = await this.kms.signCaepSessionRevokedSet({
      email: input.email,
      sessionId: input.sessionId,
      reason: input.reason
    });
    const record: CaepRevocationRecord = {
      sessionId: input.sessionId,
      userId: input.userId,
      email: input.email,
      setJwt,
      claims,
      kmsKid: kid,
      revokedAt: new Date().toISOString()
    };
    const key = `${CAEP_REVOCATIONS_PREFIX}${input.sessionId}:${input.userId}`;
    this.memoryCaep.set(key, record);
    if (this.store) {
      await this.store.put(key, JSON.stringify(record), { expirationTtl: REGISTRY_TTL_SECONDS });
    }
    return record;
  }

  async clearCaepRevocation(sessionId: string, userId: AgentUserId): Promise<void> {
    const key = `${CAEP_REVOCATIONS_PREFIX}${sessionId}:${userId}`;
    this.memoryCaep.delete(key);
    if (this.store) {
      await this.store.delete(key);
    }
  }

  async getCaepRevocation(sessionId: string, userId: AgentUserId): Promise<CaepRevocationRecord | null> {
    const key = `${CAEP_REVOCATIONS_PREFIX}${sessionId}:${userId}`;
    if (this.store) {
      const raw = await this.store.get(key);
      if (raw) {
        try {
          return JSON.parse(raw) as CaepRevocationRecord;
        } catch {
          // fall through
        }
      }
    }
    return this.memoryCaep.get(key) ?? null;
  }
}
