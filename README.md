# Flagship 1 — Agentic AI & MCP Security Gateway (`0trust-flagship-agentic-ai`)

Interactive Zero Trust workbench for **Agentic AI & Model Context Protocol (MCP) Security**, deployed at `https://new-lab.0trust.dev/agentic-ai`.

## Architecture
- **Left Pane (FinCore Personal AI Agent · Op/Eng):** Multi-user persona switcher (`Sarah Chen` / `Devon Park`) emitting both legitimate OBO operations and real-world agentic attacks (static PATs, indirect prompt injection, mutated MCP tool schema rug-pulls, CVE export abuse, and canary/recursive loops).
- **Right Pane (MCP Security Gateway & AI SecOps Console · Sec Role):** Live telemetry stream with a right-docked Slide-Over Forensic Drawer, Broken-by-Default guardrail policy controls, and a 3-Level Surgical Kill Switch (Tool-Level, Scoped CAEP User Session, Global Quarantine).
- **Top Mission Bar:** 4 Broken-by-Default missions (M1–M4) verified via live Dual Assertions (Security Block + Business Continuity).

## Local Development
```bash
npm install
npm run dev
```

## Verification
```bash
npm run typecheck
npm test
npm run build
```
