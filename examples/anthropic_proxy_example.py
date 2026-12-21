"""Send a synthetic prompt through the CordonPlane anthropic proxy."""

import argparse
import json
import os

import httpx


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run", action="store_true", help="Inspect without sending"
    )
    parser.add_argument("--stream", action="store_true", help="Print raw SSE lines")
    parser.add_argument("--model", default="claude-haiku-4-5")
    args = parser.parse_args()
    path = "/v1/messages"
    body = {
        "model": args.model,
        "messages": [
            {
                "role": "user",
                "content": "Draft a greeting for the synthetic contact alex@example.com.",
            }
        ],
        "max_tokens": 64,
        "stream": args.stream,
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
    with httpx.stream(
        "POST", url, headers=headers, json=body, timeout=60, trust_env=False
    ) as response:
        response.raise_for_status()
        if args.stream:
            for line in response.iter_lines():
                print(line, flush=True)
        else:
            response.read()
            print(json.dumps(response.json(), indent=2))


if __name__ == "__main__":
    main()
