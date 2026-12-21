"""Call the sandbox customer profile through CordonPlane."""

import argparse
import json
import os
from uuid import UUID

import httpx


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run", action="store_true", help="Inspect without sending"
    )
    parser.add_argument(
        "--tenant-id", default=os.getenv("CORDONPLANE_TENANT_ID"), type=UUID
    )
    parser.add_argument("--actor-id", default="demo")
    parser.add_argument("--actor-role", default="reader")
    args = parser.parse_args()
    if not args.tenant_id and not args.dry_run:
        parser.error("Set CORDONPLANE_TENANT_ID or pass --tenant-id")
    path = "/v1/mcp/invoke"
    body = {
        "tenant_id": str(args.tenant_id or UUID(int=1)),
        "actor_id": args.actor_id,
        "actor_role": args.actor_role,
        "tool_name": "get_customer_profile",
        "arguments": {"customer_id": "demo-001"},
        "environment": "development",
        "estimated_cost_usd": 0.01,
    }
    base = httpx.URL(os.getenv("CORDONPLANE_URL", "http://127.0.0.1:8001"))
    if (
        not base.host
        or base.userinfo
        or base.query
        or base.fragment
        or not (
            base.scheme == "https"
            or (
                base.scheme == "http" and base.host in {"127.0.0.1", "localhost", "::1"}
            )
        )
    ):
        parser.error(
            "Use an HTTPS gateway URL or HTTP on loopback, without credentials or query"
        )
    url = str(base).rstrip("/") + path
    headers = {"Authorization": "Bearer [REDACTED]", "Content-Type": "application/json"}
    if args.dry_run:
        print(
            json.dumps(
                {"method": "POST", "url": url, "headers": headers, "json": body},
                indent=2,
            )
        )
        return

    key = os.getenv("CORDONPLANE_AGENT_KEY")
    if not key:
        parser.error("Set CORDONPLANE_AGENT_KEY")
    headers["Authorization"] = "Bearer " + key
    response = httpx.post(url, headers=headers, json=body, timeout=30, trust_env=False)
    if response.status_code not in (200, 202, 403):
        response.raise_for_status()
    data = response.json()
    print(
        json.dumps(
            {
                "http_status": response.status_code,
                **{
                    name: data[name]
                    for name in (
                        "policy_decision",
                        "audit_event_id",
                        "pii_redaction",
                        "approval_hold",
                    )
                    if name in data
                },
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
