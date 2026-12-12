"""Deploy (or redeploy) the Workbench 1 comparison agent to Vertex AI Agent Runtime with Agent Identity, scaled to zero.

Run on a machine with Application Default Credentials (KB's Mac), not in CI:
    python3 -m venv .venv && . .venv/bin/activate && pip install -r agent/requirements.txt
    python3 agent/deploy.py --project zerotrust-dev-c2pig --region us-central1

Prints the engine resource name and its effective identity (SPIFFE id). Put the resource in the WB1 `agent_engine_resource`
Terraform variable and in the `wb1` block of managed-infrastructure agents.json, then run that stack's apply.sh --only <id> --bind
and redeploy once with --update so the runtime trusts the gateway root certificate. The SPIFFE id changes with the engine id.
"""
import argparse
import os

import vertexai
from vertexai import types


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--region", default="us-central1")
    ap.add_argument("--update", help="existing engine resource name to update in place instead of creating a new one")
    args = ap.parse_args()

    client = vertexai.Client(project=args.project, location=args.region, http_options={"api_version": "v1beta1"})
    str_param = lambda *names: {"type": "object", "properties": {n: {"type": "string"} for n in names}, "required": list(names)}  # noqa: E731
    config = {
        "display_name": "wb1-comparison-agent",
        "description": "Workbench 1 platform-native comparison agent. Holds no secrets; authenticates with its Agent Identity.",
        "identity_type": types.IdentityType.AGENT_IDENTITY,
        "min_instances": 0,  # scale to zero: about $1-3 a month. One always-on instance would be about $70.
        "max_instances": 2,
        "source_packages": ["wb1_agent.py", "requirements.txt"],
        "entrypoint_module": "wb1_agent",
        "entrypoint_object": "agent",
        "requirements_file": "requirements.txt",
        "python_version": "3.12",
        "class_methods": [
            {"name": "mint_credential", "api_mode": "", "parameters": str_param("audience")},
            {"name": "run_mission", "api_mode": "", "parameters": str_param("base_url", "audience", "session_id")},
        ],
    }
    os.chdir(os.path.dirname(os.path.abspath(__file__)))  # source_packages paths are relative to the working directory
    remote = client.agent_engines.update(name=args.update, config=config) if args.update else client.agent_engines.create(config=config)
    print("engine_resource =", remote.api_resource.name)
    print("effective_identity =", getattr(remote.api_resource.spec, "effective_identity", None))


if __name__ == "__main__":
    main()
