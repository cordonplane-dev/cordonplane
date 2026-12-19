"""Warm sequential and concurrent gateway profiling. Run from the gateway uv environment."""

import asyncio
import logging
import math
import sys
import tracemalloc
from collections import Counter
from pathlib import Path
from time import perf_counter
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path[:0] = [str(ROOT), str(ROOT / "gateway")]

from evals.offline_gateway import (
    INVOKE,
    fixture_headers,
    invocation,
    offline_gateway,
    seed_policies,
)
from evals.stage_profile import STAGES, profile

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


async def warmup():
    # Disposable tenants so warmup never consumes measured quotas or audit IDs.
    async with offline_gateway() as (api, _, _):
        await seed_policies(api)
        for tool, args in [
            ("get_customer_profile", PROFILE),
            ("run_readonly_sql", READ),
        ]:
            response = await api.post(
                INVOKE,
                headers=fixture_headers(0, "reader"),
                json=invocation(tool, args),
            )
            response.raise_for_status()


async def measure(memory=False, tenants=1, serial=False):
    timings = []
    checks = {}
    ids = [[] for _ in range(tenants)]
    statuses = Counter()
    elapsed = 0.0
    async with offline_gateway(tenants=tenants) as (api, calls, _):
        for i in range(tenants):
            await seed_policies(api, i)

        if memory:
            tracemalloc.start()

        async def invoke(body, index):
            body = dict(body, tenant_id=str(UUID(int=index + 1)))
            start = perf_counter()
            try:
                response = await api.post(
                    INVOKE, headers=fixture_headers(index, "reader"), json=body
                )
                statuses[response.status_code] += 1
                data = response.json()
                ids[index].append(data.get("audit_event_id"))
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
            tasks = [invoke(body, i % tenants) for i, body in enumerate(bodies)]
            outcomes = Counter(
                [await task for task in tasks]
                if serial
                else await asyncio.gather(*tasks)
            )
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
            "Budget ceiling ($100, 12 accepted and 12 denied in burst two)"
            if tenants == 1
            else "Independent budget windows",
            [invocation("get_customer_profile", PROFILE, 7)] * 24,
            {"masked": 12, "budget_exceeded": 12} if tenants == 1 else {"masked": 24},
        )
        # Zero-cost calls isolate the remaining 32 slots in the 60-request window.
        await burst(
            "Rate ceiling (60, 32 accepted and 16 denied in burst three)"
            if tenants == 1
            else "Independent rate windows",
            [invocation("run_readonly_sql", READ, 0)] * 48,
            {"read": 32, "rate_limit_exceeded": 16} if tenants == 1 else {"read": 48},
        )
        rss = peak_rss_mb()
        peak = 0
        if memory:
            peak = tracemalloc.get_traced_memory()[1] / 1e6
            tracemalloc.stop()
        n = len(timings)
        checks["Expected statuses and no transport errors"] = statuses == (
            {200: 60, 403: 36} if tenants == 1 else {200: 88, 403: 8}
        )
        checks["Distinct audit IDs"] = len({x for group in ids for x in group}) == n
        for i, group in enumerate(ids):
            headers = fixture_headers(i, "admin")
            events = (
                await api.get("/v1/admin/audit?limit=200", headers=headers)
            ).json()
            verification = (
                await api.post("/v1/admin/audit/verify", headers=headers)
            ).json()
            checks[f"Tenant {i + 1} contiguous audit sequences and verified chain"] = (
                [row["seq"] for row in reversed(events)]
                == list(range(1, len(group) + 1))
                and set(group) == {row["id"] for row in events}
                and verification.get("status") == "valid"
                and verification.get("event_count") == len(group)
                and bool(events)
                and verification.get("chain_head_hash") == events[0]["event_hash"]
            )
    if not all(checks.values()):
        raise RuntimeError([k for k, v in checks.items() if not v])
    return timings, elapsed, checks, rss, peak


async def sample(**kwargs):
    rows = []
    with profile(rows):
        times, elapsed, checks, rss, _ = await measure(**kwargs)
    if len(rows) != 96 or sum("upstream_forward" in r for r in rows) != (
        88 if kwargs.get("tenants", 1) > 1 else 60
    ):
        raise RuntimeError("Incomplete stage sample")
    return {
        name: percentiles([row[name] for row in rows if name in row])
        for name in (
            *STAGES,
            "pre_redaction",
            "post_audit",
            "full",
            "deterministic",
            "residual",
        )
    } | {
        "end": percentiles(times),
        "throughput": len(times) / elapsed,
        "rss": rss,
        "checks": checks,
    }


# Frozen warm control, gateway 13c64af. Re-running the optimized code must
# never overwrite the control with a second optimized sample.
BEFORE = {
    "auth": [0.89, 1.56, 5.88],
    "pii_redact": [1312.56, 4230.51, 4341.35],
    "policy_eval": [3.78, 14.51, 20.83],
    "hitl_gate": [0.01, 0.01, 0.01],
    "budget_reserve": [0.14, 0.30, 1.35],
    "upstream_forward": [275.16, 1031.13, 1202.47],
    "audit_append": [9.61, 34.17, 60.66],
    "residual": [301.12, 410.15, 429.60],
    "full": [1696.82, 4550.06, 4652.00],
    "deterministic": [310.65, 415.02, 433.47],
    "end": [1731.66, 4684.29, 4806.77],
    "throughput": 10.5423,
    "rss": 239.43168,
}


def row(name, values):
    return f"| {name} | " + " | ".join(f"{v:.2f}" for v in values) + " |"


def target(values):
    return "PASS" if values[1] <= 50 else "FAIL"


async def run():
    await warmup()
    single = await sample()
    serial = await sample(serial=True)
    multi = await sample(tenants=5)
    _, _, _, rss, peak = await measure(memory=True)
    lines = [
        "# Offline gateway load report",
        "",
        (
            "Native Windows, HTTPX ASGITransport for gateway and sandbox, synchronous in-memory SQLite "
            "with one connection and a per-key in-memory fixed-window Redis stand-in. "
            "Each run uses fresh state after an untimed profile and SQL warmup. "
            "Nearest-rank wall times in ms. No external services or tracing exporter."
        ),
        "",
        "## Before Optimization",
        "",
        (
            "PR #19 recorded full pipeline p95 of 7,010.24 ms and end-to-end p95 of 7,236.47 ms. "
            "The separate warm control below was measured on 13c64af with local stage timers. "
            "Use that control for the paired comparison. Timing varies with scheduling."
        ),
        "",
        "| Stage | Before p50 | Before p95 | Before p99 | After p50 | After p95 | After p99 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        *[row(name, BEFORE[name] + single[name]) for name in (*STAGES, "residual")],
        "",
        (
            "Stage samples include only calls reaching each stage. Input and output redaction are summed per request. "
            "Residual is wall time outside the seven spans, including middleware, request validation, "
            "event-loop scheduling and response delivery. Percentiles are calculated after subtraction, never added."
        ),
        "",
        "## One tenant, concurrent bursts",
        "",
        "| Version | Full p50 | Full p95 | Full p99 | End-to-end p95 | req/s | Peak RSS MB |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        *[
            row(label, r["full"] + [r["end"][1], r["throughput"], r["rss"]])
            for label, r in [("Before", BEFORE), ("After", single)]
        ],
        "",
        "## Warm workloads",
        "",
        (
            "All runs use the same 96 inputs. Sequential runs await one response at a time. "
            "Concurrent runs launch groups of 24, 24 and 48. Five tenants share the same database "
            "and split calls round-robin within each group. Independent quotas admit 88 calls versus 60, "
            "so this comparison includes additional sandbox and redaction work."
        ),
        "",
        (
            "Full pipeline excludes each call's upstream HTTP wait. Deterministic time also excludes "
            "the entire Presidio stage including worker wait, regex and anonymization. "
            "It retains other queueing and contention. Only deterministic p95 is the 50 ms target. "
            "Other rows show the same threshold for context."
        ),
        "",
        "| Workload / time | p50 | p95 | p99 | p95 <= 50 ms |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for label, run_data in [
        ("Control concurrent", BEFORE),
        ("Sequential", serial),
        ("Concurrent", single),
        ("Five tenants", multi),
    ]:
        for metric in ("end", "full", "deterministic"):
            values = run_data[metric]
            lines.append(row(f"{label} / {metric}", values) + f" {target(values)} |")
    lines += [
        "",
        "## Interpretation and checks",
        "",
        (
            "The control had one analyzer cache miss and 733 hits. Presidio already ran off-loop, "
            "but invoked spaCy per field and rebuilt the anonymizer per inspection. Redaction dominated "
            "the warm control. The new path batches small payloads and bounds NLP workers. "
            "CEL now caches compiled source while reading current tenant policies on every call."
        ),
        "",
        (
            f"After optimization, redaction p95 was {single['pii_redact'][1]:.2f} ms, residual p95 "
            f"was {single['residual'][1]:.2f} ms and audit append p95 was {single['audit_append'][1]:.2f} ms. "
            "The deterministic metric still includes time waiting for the event loop during bursts. "
            f"The gap from auth completion to first redaction had p95 {single['pre_redaction'][1]:.2f} ms. "
            f"Audit completion to response finish had p95 {single['post_audit'][1]:.2f} ms. "
            "These intervals include scheduling. Inline ASGI middleware and async dependency factories "
            "remove task and thread handoffs before redaction. "
            "SQLite statements run serially and the fixture's advisory lock is a no-op. "
            "This does not measure PostgreSQL lock contention, RLS or live Redis Lua performance. "
            "The production transaction locks only the audit head read, chained event construction and insert."
        ),
        "",
        (
            f"- **{'PASS' if rss <= 1500 else 'FAIL'}** Process peak RSS {rss:.2f} MB through all runs against 1,500 MB. "
            f"Peak traced Python allocations {peak:.2f} MB in a separate repeat of the single-tenant bursts."
        ),
        "- **PASS** Every run returned the expected decisions, masking and upstream counts with zero 5xx or transport failures.",
        "- **PASS** Unique audit IDs, contiguous sequences, verified chains and matching heads for every tenant.",
        "- **PASS** One tenant admitted 16 calls at $1 then 12 at $7. The budget blocked 12 and the 60-call rate window blocked 16.",
        "",
        "Run from the repository root with `uv run --locked --directory gateway python ../evals/load_test.py`.",
    ]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf8", newline="\n")


if __name__ == "__main__":
    logging.disable(logging.WARNING)
    asyncio.run(run())
