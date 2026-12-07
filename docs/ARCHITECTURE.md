# Flagship 1 — Agentic AI & MCP Security Gateway (`0trust-flagship-agentic-ai`)

> **Public Route:** `https://new-lab.0trust.dev/agentic-ai`  
> **API Prefix:** `/api/agentic-ai/*` · **KV Prefix:** `flagship1:agentic:` (1h TTL)  
> **Terraform State:** `gs://0trust-dev-tfstate` (`prefix = "flagships/agentic-ai"`)

---

## Architecture Overview

![Flagship 1 Agentic AI & MCP Security Gateway Architecture](diagrams/agentic_ai_architecture.svg)

Flagship 1 implements an **Adaptive Split-View** Zero Trust workbench with strict separation between the **Operator / Engineering Task Screen** (Left Pane) and the **Security Role Control Plane** (Right Pane):

1. **Edge & Identity (`0trust-lab-router` + Cloudflare Access):**
   - `new-lab.0trust.dev/agentic-ai` and `new-lab.0trust.dev/api/agentic-ai/*` are protected by Cloudflare Access (`Okta temp-security-pass`, 12h session).
   - `0trust-lab-router` verifies the Access JWT, injects `X-Verified-User-Name` / `X-Verified-User-Email`, propagates W3C `traceparent`, and routes API calls to Cloud Run (or Pages Functions fallback).
2. **FinCore Personal AI Agent (Left Pane · Op/Eng Task Screen):**
   - Multi-user persona selector (`Sarah Chen`, `Devon Park`) to verify session-level blast radius.
   - Emits both **Good** events (scoped OBO `get_order_status` on Order `#4102`, clean `summarize_ticket` on Ticket `#301`) and **Bad** events (static PAT, Poisoned Ticket `#402` indirect prompt injection, mutated MCP tool schema rug-pull, `export_customers` CVE abuse, `CUST-CANARY-999` + recursive loop).
3. **MCP Security Gateway & AI SecOps Console (Right Pane · Sec Role Control Plane):**
   - **Live Gateway Telemetry:** Real-time stream (`All` / `Bad` / `Good`) with a right-docked Slide-Over Forensic Drawer (`InspectionDrawer`) displaying decoded OBO vs. PAT proofs (`sub`, `act`, `scope`), `tool_schema_sha256`, and intent-vs.-action analysis.
   - **Guardrail Policies (Broken-by-Default):** `blockPersonalPat: false`, `promptInjectionShield: false`, `toolSchemaPinning: false`, `dlpCanaryGuard: true`, `autoLoopBreaker: false`.
   - **3-Level Kill Switch:**
     - **Level 1 (Tool-Level):** Per-tool freeze (`503 TOOL_FROZEN`).
     - **Level 2 (Scoped CAEP Session):** Per-user revoke (`401 SESSION_REVOKED`).
     - **Level 3 (Global Quarantine):** Fleet-wide `IAM Deny *` (`503 AGENT_QUARANTINED`).
4. **4 Broken-by-Default Missions (Dual Assertions):**
   - Every mission requires **both** a security block assertion AND a business continuity assertion verified live against `/api/agentic-ai/*`.
