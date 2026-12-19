"""Offline single-tenant contention check. Run from the gateway uv environment."""

import asyncio
import logging
import math
import sys
import tracemalloc
from unittest.mock import patch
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
from app.core import metrics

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


def peak_rss_mb():
    """OS high-water mark including model initialization, in decimal MB."""
    if sys.platform == "win32":
        import ctypes as ct
        from ctypes import wintypes as wt

        class Counters(ct.Structure):
            _fields_ = [
                ("cb", wt.DWORD),
                ("faults", wt.DWORD),
                ("peak", ct.c_size_t),
                ("rest", ct.c_size_t * 7),
            ]

        counters = Counters()
        process = ct.windll.kernel32.GetCurrentProcess
        process.restype = wt.HANDLE
        read = ct.windll.psapi.GetProcessMemoryInfo
        read.argtypes = [wt.HANDLE, ct.POINTER(Counters), wt.DWORD]
        if not read(process(), ct.byref(counters), ct.sizeof(counters)):
            raise ct.WinError()
        return counters.peak / 1e6
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak * (1 if sys.platform == "darwin" else 1024) / 1e6


def percentiles(samples):
    ordered = sorted(samples)
    return [ordered[math.ceil(len(ordered) * p / 100) - 1] for p in (50, 95, 99)]


async def measure(memory=False):
    timings = []
    checks = {}
    ids = []
    statuses = Counter()
    elapsed = 0.0
    async with offline_gateway() as (api, calls, _):
        await seed_policies(api)
        analyzer("en_core_web_sm")  # Exclude model initialization from the bursts.

        if memory:
            tracemalloc.start()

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
        rss = peak_rss_mb()
        peak = 0
        if memory:
            peak = tracemalloc.get_traced_memory()[1] / 1e6
            tracemalloc.stop()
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

    return timings, elapsed, checks, rss, peak


async def run():
    pipeline = []
    waits = []
    observe = metrics.observe

    def collect(obs, elapsed):
        observe(obs, elapsed)
        if obs.route == INVOKE:
            pipeline.append(max(0, elapsed - obs.upstream) * 1000)
            if obs.upstream:
                waits.append(obs.upstream * 1000)

    with patch.object(metrics, "observe", collect):
        timings, elapsed, checks, rss, _ = await measure()
    _, _, memory_checks, memory_rss, peak = await measure(memory=True)
    n = len(timings)
    checks["Every call measured and 60 upstream waits recorded"] = (
        len(pipeline) == n and len(waits) == 60
    )
    checks["Repeated burst invariants with allocation tracking"] = all(
        memory_checks.values()
    )
    latencies = percentiles(timings)
    overhead = percentiles(pipeline)
    memory = max(rss, memory_rss)

    def row(label, values):
        return f"| {label} | " + " | ".join(f"{v:.2f}" for v in values) + " |"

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
        "## Pipeline and memory targets",
        "",
        "| Sample | p50 (ms) | p95 (ms) | p99 (ms) |",
        "| --- | ---: | ---: | ---: |",
        row(f"Gateway excluding upstream ({len(pipeline)})", overhead),
        row(f"Mock upstream HTTP wait ({len(waits)})", percentiles(waits)),
        "",
        f"- **{'PASS' if overhead[1] <= 50 else 'FAIL'}** Pipeline p95 {overhead[1]:.2f} ms against 50 ms.",
        f"- **{'PASS' if memory <= 1500 else 'FAIL'}** Peak process RSS {memory:.2f} MB against 1.5 GB (1,500 MB).",
        f"- Peak traced Python allocations during repeated bursts were {peak:.2f} MB.",
        "",
        "Pipeline time subtracts each request's HTTP wait before ranking. It includes queueing, "
        "redaction, policy, budget, audit and response work. Denials have zero upstream wait. "
        "The timing pass runs without allocation tracing. The second pass repeats all bursts "
        "with tracemalloc. RSS uses the process high-water mark through both passes, including "
        "model loading and tracing overhead. Telemetry export is disabled.",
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
