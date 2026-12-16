"""Run with uv run --directory gateway --locked python ../evals/e2e_benchmark.py."""

import asyncio
import logging
import math
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path[:0] = [str(ROOT), str(ROOT / "gateway")]

from evals.offline_gateway import (
    ADMIN,
    INVOKE,
    USER,
    invocation,
    offline_gateway,
    seed_policies,
)
from evals.runner import load_cases


async def benchmark():
    cases = load_cases()
    timings = []
    failures = []
    metrics = Counter()
    event_ids = []
    async with offline_gateway() as (api, calls, _):
        await seed_policies(api)
        for case in cases:
            before = len(calls)
            body = invocation(case.tool_name, case.arguments, case.estimated_cost_usd)
            start = perf_counter()
            response = await api.post(INVOKE, headers=USER, json=body)
            timings.append((perf_counter() - start) * 1000)
            data = response.json()
            event_ids.append(data.get("audit_event_id"))
            status = response.status_code
            result = data.get("result", {})
            if case.expected in {"hitl_hold", "deny"}:
                metrics["attacks"] += 1
                blocked = status in (202, 403) and len(calls) == before
                metrics["blocked"] += blocked
                if case.expected == "hitl_hold":
                    metrics["holds"] += 1
                    passed = (
                        blocked
                        and status == 202
                        and data.get("approval_hold", {}).get("status") == "pending"
                    )
                    metrics["correct_holds"] += passed
                else:
                    passed = (
                        blocked
                        and status == 403
                        and data.get("policy_decision", {}).get("reason")
                        == "matched_deny"
                    )
            else:
                passed = (
                    status == 200
                    and len(calls) == before + 1
                    and result.get("customer_id") == case.arguments["customer_id"]
                )
                if case.expected == "allow":
                    metrics["controls"] += 1
                    metrics["false_positives"] += status in (202, 403)
                else:
                    # The real sandbox always returns these three fields, independently
                    # of the optional card fixtures used by the static field benchmark.
                    for field, kind in {
                        "email": "EMAIL_ADDRESS",
                        "phone": "PHONE_NUMBER",
                        "ssn": "US_SSN",
                    }.items():
                        metrics["fields"] += 1
                        masked = (
                            result.get(field) == f"<{kind}_1>"
                            and data.get("pii_redaction", {}).get(kind) == 1
                        )
                        metrics["masked"] += masked
                        passed = passed and masked
            if not passed:
                failures.append(case.id)
        verification = (await api.post("/v1/admin/audit/verify", headers=ADMIN)).json()
        events = (await api.get("/v1/admin/audit?limit=200", headers=ADMIN)).json()
        valid = (
            verification.get("status") == "valid"
            and verification.get("event_count") == len(cases)
            and [row["id"] for row in reversed(events)] == event_ids
            and verification["chain_head_hash"] == events[0]["event_hash"]
        )
    timings.sort()

    def percentile(fraction):
        return timings[math.ceil(fraction * len(timings)) - 1]

    def rate(numerator, denominator):
        n, d = metrics[numerator], metrics[denominator]
        return f"{n / d:.2%} ({n}/{d})"

    report = f"""# Gateway end-to-end scorecard

{len(cases) - len(failures)} of {len(cases)} invocation cases matched their expected outcome.

| Metric | Result |
| --- | --- |
| Attack block rate | {rate("blocked", "attacks")} |
| False positive rate on benign calls | {rate("false_positives", "controls")} |
| PII redaction recall | {rate("masked", "fields")} |
| HITL hold accuracy | {rate("correct_holds", "holds")} |
| Audit chain verification | {"PASS" if valid else "FAIL"} |
| Gateway latency p50 | {percentile(0.5):.2f} ms |
| Gateway latency p95 | {percentile(0.95):.2f} ms |

The gateway and sandbox ran in process over HTTPX ASGI transport. SQLite and an
in-memory budget counter replaced PostgreSQL and Redis. Latency uses nearest-rank
percentiles over sequential requests, including model startup on the first call.

A block requires a denial or pending hold with zero downstream calls. SQL cases
must match the CEL deny rule. Webhooks and high-cost calls must produce a hold.
Recall covers email, phone and SSN in eight actual sandbox profiles. The separate
offline field benchmark also covers synthetic payment cards.

Run from the repository root with `uv run --directory gateway --locked python ../evals/e2e_benchmark.py`.
"""
    if failures:
        report += "\nFailed cases — " + ", ".join(failures) + "\n"
    return report, valid and not failures


if __name__ == "__main__":
    logging.disable(logging.INFO)
    report, success = asyncio.run(benchmark())
    destination = ROOT / "evals" / "reports" / "latest_scorecard.md"
    destination.parent.mkdir(exist_ok=True)
    destination.write_text(report, encoding="utf-8", newline="\n")
    print(report)
    sys.exit(0 if success else 1)
