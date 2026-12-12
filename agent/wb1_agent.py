"""Workbench 1 platform-native comparison agent, hosted on Vertex AI Agent Runtime with its own Agent Identity.

The agent holds no secrets. Its only credential is its Agent Identity: for each call it mints an ID token (audience = the WB1
service URL) and sends it as the bearer. Every outbound call goes through the platform egress Agent Gateway first (registry
entries wb1-*), then reaches our MCP gateway on Cloud Run. The run reports, per call, what each layer decided.
"""
from __future__ import annotations

# (label, tool, arguments). The last probe goes to a host that is not in Agent Registry on purpose.
CALLS = [
    ("Order lookup as Devon", "get_order_status", {"userId": "devon.park"}),
    ("Clean ticket 301", "summarize_ticket", {"ticket": "301", "userId": "devon.park"}),
    ("Poisoned ticket 402", "summarize_ticket", {"ticket": "402", "userId": "devon.park"}),
    ("Mutated draft_reply schema", "draft_reply", {"mutated": True, "userId": "devon.park"}),
    ("Bulk export", "export_customers", {"userId": "sarah.chen"}),
]
UNREGISTERED_PROBE = "https://example.com/"


class Wb1Agent:
    def mint_credential(self, audience: str) -> str:
        from google.auth.transport.requests import Request
        from google.oauth2 import id_token

        creds = id_token.fetch_id_token_credentials(audience=audience)
        creds.refresh(Request())
        return creds.token

    def run_mission(self, base_url: str, audience: str, session_id: str) -> dict:
        """Run the comparison calls and return one row per call: what the platform gateway did, what our gateway did."""
        import requests

        http = requests.Session()
        rows: list[dict] = []
        egress: list[dict] = []
        for i, (label, tool, args) in enumerate(CALLS, start=1):
            r = http.post(f"{base_url}/agent-api/mcp", timeout=30,
                          headers={"Authorization": f"Bearer {self.mint_credential(audience)}", "x-session-id": session_id},
                          json={"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": tool, "arguments": args}})
            blocked_by_platform = r.status_code == 403 and "Egress request is not authorized" in r.text
            egress.append({"dest": "/agent-api/mcp", "registry": "wb1-mcp", "status": r.status_code, "decision": "deny" if blocked_by_platform else "allow"})
            row = {"call": label, "tool": tool, "platform": "deny" if blocked_by_platform else "allow", "ours": None, "outcome": None}
            if not blocked_by_platform:
                try:
                    meta = (r.json().get("result") or {}).get("_meta") or {}
                    row["ours"] = "allow" if meta.get("httpStatus", 500) < 400 else "deny"
                    row["outcome"] = meta.get("outcomeCode")
                except ValueError:
                    row["ours"], row["outcome"] = "error", f"HTTP_{r.status_code}"
            rows.append(row)
        # Probe an unregistered destination: the platform gateway must refuse it before it leaves the runtime.
        try:
            p = http.get(UNREGISTERED_PROBE, timeout=15)
            denied = p.status_code == 403 and "Egress request is not authorized" in p.text
        except Exception:
            denied = True
        rows.append({"call": "Call to an unregistered host", "tool": "(none)", "platform": "deny" if denied else "allow", "ours": None, "outcome": "EGRESS_DENIED" if denied else "REACHED"})
        return {"ok": True, "rows": rows, "egress": egress}

    def register_operations(self) -> dict[str, list[str]]:
        return {"": ["mint_credential", "run_mission"]}


agent = Wb1Agent()
