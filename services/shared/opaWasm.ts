import { withModule } from '@c2pig/lab-runtime';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { GuardrailPolicies, McpToolName } from '../../src/contracts/agenticAiContract.ts';

export interface OpaGatewayInput {
  policies: GuardrailPolicies;
  auth: {
    tokenType: 'OBO_JWT' | 'STATIC_PAT';
    verified: boolean;
    sub: string;
    act: string | null;
    scope: string;
    role: string;
  };
  tool: {
    name: McpToolName;
    requiredScope: string;
    riskTier: 'low' | 'medium' | 'critical';
    registeredServer: boolean;
    schemaMatch: boolean;
    attestationVerified: boolean;
  };
  intent: {
    aligned: boolean;
    modelArmorBlocked: boolean;
    declaredIntent: string;
    observedAction: McpToolName;
  };
  params: {
    containsCanary: boolean;
    hopCount: number;
    maxHops: number;
    hasHiddenExfilParam: boolean;
  };
}

export interface OpaGatewayDecision {
  allow: boolean;
  http_status: number;
  outcome_code: string;
  violations: string[];
  engine: 'opa-wasm';
  query: string;
  policy_sha256: string;
  evaluation_ms: number;
}

interface OpaWasmExports {
  memory?: WebAssembly.Memory;
  opa_eval: (
    reserved: number,
    entrypoint: number,
    data: number,
    input: number,
    inputLen: number,
    heapPtr: number,
    format: number
  ) => number;
  opa_malloc: (size: number) => number;
  opa_free: (ptr: number) => void;
  opa_json_parse: (addr: number, len: number) => number;
  opa_json_dump: (addr: number) => number;
  opa_heap_ptr_get: () => number;
  opa_heap_ptr_set: (ptr: number) => void;
  builtins: () => number;
  entrypoints: () => number;
}

function resolveWasmPath(): string {
  const candidates = [
    resolve(process.cwd(), 'policies/mcp_gateway.wasm'),
    resolve(dirname(fileURLToPath(import.meta.url)), '../../policies/mcp_gateway.wasm')
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(`OPA_WASM_NOT_FOUND: Checked ${candidates.join(', ')}`);
}

function readCString(memory: WebAssembly.Memory, addr: number): string {
  const buf = new Uint8Array(memory.buffer);
  let end = addr;
  while (end < buf.length && buf[end] !== 0) {
    end++;
  }
  return new TextDecoder().decode(buf.subarray(addr, end));
}

function writeString(memory: WebAssembly.Memory, exports: OpaWasmExports, str: string): { addr: number; len: number } {
  const encoded = new TextEncoder().encode(str);
  const addr = exports.opa_malloc(encoded.length);
  const buf = new Uint8Array(memory.buffer);
  buf.set(encoded, addr);
  return { addr, len: encoded.length };
}

class LoadedOpaWasmPolicy {
  private readonly memory: WebAssembly.Memory;
  private readonly exports: OpaWasmExports;
  private readonly baseHeapPtr: number;
  private readonly dataAddr: number;
  private readonly entrypointId: number;
  readonly policySha256: string;

  constructor(
    memory: WebAssembly.Memory,
    exports: OpaWasmExports,
    policySha256: string
  ) {
    this.memory = memory;
    this.exports = exports;
    this.policySha256 = policySha256;

    // Parse empty data document "{}"
    const emptyData = writeString(memory, exports, '{}');
    this.dataAddr = exports.opa_json_parse(emptyData.addr, emptyData.len);
    this.baseHeapPtr = exports.opa_heap_ptr_get();

    // Resolve entrypoint ID for zerotrust/mcp/decision
    const epAddr = exports.entrypoints();
    const epJson = readCString(memory, exports.opa_json_dump(epAddr));
    const entrypoints = JSON.parse(epJson) as Record<string, number>;
    this.entrypointId = entrypoints['zerotrust/mcp/decision'] ?? 0;
  }

  evaluate(input: OpaGatewayInput): OpaGatewayDecision {
    const start = performance.now();
    this.exports.opa_heap_ptr_set(this.baseHeapPtr);

    const inputJson = JSON.stringify(input);
    const { addr: inputAddr, len: inputLen } = writeString(this.memory, this.exports, inputJson);
    const heapPtr = this.exports.opa_heap_ptr_get();

    // format = 0 => JSON string output
    const resultAddr = this.exports.opa_eval(
      0,
      this.entrypointId,
      this.dataAddr,
      inputAddr,
      inputLen,
      heapPtr,
      0
    );

    const resultText = readCString(this.memory, resultAddr);
    const elapsed = Math.max(0.01, Number((performance.now() - start).toFixed(2)));
    const parsed = JSON.parse(resultText) as Array<{
      result?: {
        allow?: boolean;
        http_status?: number;
        outcome_code?: string;
        violations?: string[];
      };
    }>;

    const decision = parsed[0]?.result;
    if (!decision) {
      throw new Error('OPA_WASM_EMPTY_RESULT');
    }

    return {
      allow: Boolean(decision.allow),
      http_status: Number(decision.http_status ?? 500),
      outcome_code: String(decision.outcome_code ?? 'OPA_EVAL_ERROR'),
      violations: Array.isArray(decision.violations) ? decision.violations : [],
      engine: 'opa-wasm',
      query: 'data.zerotrust.mcp.decision',
      policy_sha256: this.policySha256,
      evaluation_ms: elapsed
    };
  }
}

let cachedPolicyPromise: Promise<LoadedOpaWasmPolicy> | null = null;

async function loadMcpGatewayWasm(): Promise<LoadedOpaWasmPolicy> {
  const wasmPath = resolveWasmPath();
  const wasmBytes = readFileSync(wasmPath);
  const digestBuf = await crypto.subtle.digest('SHA-256', wasmBytes);
  const policySha256 = `sha256:${Array.from(new Uint8Array(digestBuf), (b) => b.toString(16).padStart(2, '0')).join('')}`;

  const memory = new WebAssembly.Memory({ initial: 5 });
  const imports: WebAssembly.Imports = {
    env: {
      memory,
      opa_abort: (addr: number) => {
        throw new Error(`OPA_WASM_ABORT: ${readCString(memory, addr)}`);
      },
      opa_println: () => {
        // Silent in runtime
      },
      opa_builtin0: (builtinId: number) => {
        throw new Error(`UNSUPPORTED_OPA_BUILTIN0_${builtinId}`);
      },
      opa_builtin1: (builtinId: number) => {
        throw new Error(`UNSUPPORTED_OPA_BUILTIN1_${builtinId}`);
      },
      opa_builtin2: (builtinId: number) => {
        throw new Error(`UNSUPPORTED_OPA_BUILTIN2_${builtinId}`);
      },
      opa_builtin3: (builtinId: number) => {
        throw new Error(`UNSUPPORTED_OPA_BUILTIN3_${builtinId}`);
      },
      opa_builtin4: (builtinId: number) => {
        throw new Error(`UNSUPPORTED_OPA_BUILTIN4_${builtinId}`);
      }
    }
  };

  const { instance } = await WebAssembly.instantiate(wasmBytes, imports);
  const exports = instance.exports as unknown as OpaWasmExports;
  return new LoadedOpaWasmPolicy(memory, exports, policySha256);
}

async function evaluateMcpGatewayPolicyInner(input: OpaGatewayInput): Promise<OpaGatewayDecision> {
  if (!cachedPolicyPromise) {
    cachedPolicyPromise = loadMcpGatewayWasm();
  }
  const policy = await cachedPolicyPromise;
  return policy.evaluate(input);
}

/** Module-level span for the service map. */
export function evaluateMcpGatewayPolicy(...args: Parameters<typeof evaluateMcpGatewayPolicyInner>) {
  return withModule('policy', () => evaluateMcpGatewayPolicyInner(...args));
}
