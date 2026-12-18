"""Offline single-tenant contention check. Run from the gateway uv environment."""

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

from app.pii.redactor import analyzer

REPORT = ROOT / "evals/reports/load_report.md"
READ = {"query": "SELECT * FROM customers"}
PROFILE = {"customer_id": "demo-001"}


def masked(data):
    result = data.get("result", {})
    return all(
        result.get(field) == f"<{kind}_1>"
        and data.get("pii_redaction", {}).get(kind) == 1
        for field, kind in (
            ("email", "EMAIL_ADDRESS"),
            ("phone", "PHONE_NUMBER"),
            ("ssn", "US_SSN"),
        )
    )


async def run():
    timings = []
    checks = {}
    ids = []
    statuses = Counter()
    elapsed = 0.0
    async with offline_gateway() as (api, calls, _):
        await seed_policies(api)
        analyzer("en_core_web_sm")  # Exclude model initialization from the bursts.

        async def invoke(body):
            start = perf_counter()
            try:
                response = await api.post(INVOKE, headers=USER, json=body)
                statuses[response.status_code] += 1
                data = response.json()
                ids.append(data.get("audit_event_id"))
                if response.status_code == 403:
                    return data["policy_decision"]["reason"]
                if (
                    response.status_code == 200
                    and data["policy_decision"]["effect"] == "allow"
                ):
                    if body["tool_name"] == "get_customer_profile":
                        return "masked" if masked(data) else "unmasked"
                    if body["arguments"] == READ and data["result"]["rows"]:
                        return "read"
                return "unexpected"
            except Exception as exc:  # noqa: BLE001 - Count ASGI failures without aborting the burst.
                # ASGITransport propagates application errors instead of returning 500.
                return type(exc).__name__
            finally:
                timings.append((perf_counter() - start) * 1000)

        async def burst(label, bodies, expected):
            nonlocal elapsed
            before = len(calls)
            start = perf_counter()
            outcomes = Counter(await asyncio.gather(*(invoke(body) for body in bodies)))
            elapsed += perf_counter() - start
            checks[label] = outcomes == expected and len(calls) - before == (
                expected.get("read", 0) + expected.get("masked", 0)
            )
            print(label, dict(outcomes))

        await burst(
            "Mixed reads, policy denials and PII masking",
            [
                invocation("run_readonly_sql", READ, 1),
                invocation(
                    "run_readonly_sql", {"query": "SELECT * FROM other_fixture"}, 1
                ),
                invocation("get_customer_profile", PROFILE, 1),
            ]
            * 8,
            {"read": 8, "matched_deny": 8, "masked": 8},
        )
        # 16 accepted at $1 leaves exactly 12 admissions at $7.
        await burst(
            "Budget ceiling ($100, 12 accepted and 12 denied in burst two)",
            [invocation("get_customer_profile", PROFILE, 7)] * 24,
            {"masked": 12, "budget_exceeded": 12},
        )
        # Zero-cost calls isolate the remaining 32 slots in the 60-request window.
        await burst(
            "Rate ceiling (60, 32 accepted and 16 denied in burst three)",
            [invocation("run_readonly_sql", READ, 0)] * 48,
            {"read": 32, "rate_limit_exceeded": 16},
        )
        n = len(timings)
        checks["No HTTP 5xx or transport failures"] = statuses == {200: 60, 403: 36}
        events = (await api.get("/v1/admin/audit?limit=200", headers=ADMIN)).json()
        verification = (await api.post("/v1/admin/audit/verify", headers=ADMIN)).json()
        checks["Unique contiguous sequences and one audit ID per call"] = (
            [row["seq"] for row in reversed(events)] == list(range(1, n + 1))
            and len(set(ids)) == n
            and set(ids) == {row["id"] for row in events}
        )
        checks["verify_chain and latest hash"] = (
            verification.get("status") == "valid"
            and verification.get("event_count") == n
            and bool(events)
            and verification.get("chain_head_hash") == events[0]["event_hash"]
        )

    timings.sort()
    latencies = [timings[math.ceil(n * p / 100) - 1] for p in (50, 95, 99)]
    lines = [
        "# Offline gateway load report",
        "",
        (
            "One tenant, three consecutive bursts of 24, 24 and 48 concurrent calls. "
            "Nearest-rank latencies include both ASGI apps. Throughput excludes setup, "
            "model warmup and final audit verification."
        ),
        "",
        "| Calls | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |",
        "| ---: | ---: | ---: | ---: | ---: |",
        f"| {n} | " + " | ".join(f"{v:.2f}" for v in [*latencies, n / elapsed]) + " |",
        "",
        "## Invariants",
        "",
        *[f"- **{'PASS' if ok else 'FAIL'}** {label}" for label, ok in checks.items()],
        "",
        (
            "The offline fixture uses synchronous SQLite transactions and an in-memory "
            "fixed-window budget. PostgreSQL lock contention, Redis Lua execution and "
            "network latency require separate live testing."
        ),
    ]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if not all(checks.values()):
        raise SystemExit("Load verification failed. See evals/reports/load_report.md")


if __name__ == "__main__":
    logging.disable(logging.WARNING)
    asyncio.run(run())
