# Offline gateway load report

Native Windows, HTTPX ASGITransport for gateway and sandbox, synchronous in-memory SQLite with one connection and a per-key in-memory fixed-window Redis stand-in. Each run uses fresh state after an untimed profile and SQL warmup. Nearest-rank wall times in ms. No external services or tracing exporter.

## Before Optimization

PR #19 recorded full pipeline p95 of 7,010.24 ms and end-to-end p95 of 7,236.47 ms. The separate warm control below was measured on 13c64af with local stage timers. Use that control for the paired comparison. Timing varies with scheduling.

| Stage | Before p50 | Before p95 | Before p99 | After p50 | After p95 | After p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| auth | 0.89 | 1.56 | 5.88 | 3.73 | 7.20 | 9.41 |
| pii_redact | 1312.56 | 4230.51 | 4341.35 | 762.99 | 2166.68 | 2303.72 |
| policy_eval | 3.78 | 14.51 | 20.83 | 3.70 | 6.66 | 10.95 |
| hitl_gate | 0.01 | 0.01 | 0.01 | 0.01 | 0.01 | 0.03 |
| budget_reserve | 0.14 | 0.30 | 1.35 | 0.22 | 0.38 | 0.65 |
| upstream_forward | 275.16 | 1031.13 | 1202.47 | 316.45 | 660.57 | 724.80 |
| audit_append | 9.61 | 34.17 | 60.66 | 6.64 | 12.61 | 14.62 |
| residual | 301.12 | 410.15 | 429.60 | 2.43 | 3.68 | 5.26 |

Stage samples include only calls reaching each stage. Input and output redaction are summed per request. Residual is wall time outside the seven spans, including middleware, request validation, event-loop scheduling and response delivery. Percentiles are calculated after subtraction, never added.

## One tenant, concurrent bursts

| Version | Full p50 | Full p95 | Full p99 | End-to-end p95 | req/s | Peak RSS MB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Before | 1696.82 | 4550.06 | 4652.00 | 4684.29 | 10.54 | 239.43 |
| After | 774.70 | 2186.45 | 2316.80 | 2578.98 | 16.73 | 236.89 |

## Warm workloads

All runs use the same 96 inputs. Sequential runs await one response at a time. Concurrent runs launch groups of 24, 24 and 48. Five tenants share the same database and split calls round-robin within each group. Independent quotas admit 88 calls versus 60, so this comparison includes additional sandbox and redaction work.

Full pipeline excludes each call's upstream HTTP wait. Deterministic time also excludes the entire Presidio stage including worker wait, regex and anonymization. It retains other queueing and contention. Only deterministic p95 is the 50 ms target. Other rows show the same threshold for context.

| Workload / time | p50 | p95 | p99 | p95 <= 50 ms |
| --- | ---: | ---: | ---: | --- |
| Control concurrent / end | 1731.66 | 4684.29 | 4806.77 | FAIL |
| Control concurrent / full | 1696.82 | 4550.06 | 4652.00 | FAIL |
| Control concurrent / deterministic | 310.65 | 415.02 | 433.47 | FAIL |
| Sequential / end | 48.62 | 79.75 | 183.97 | FAIL |
| Sequential / full | 44.22 | 72.85 | 179.30 | FAIL |
| Sequential / deterministic | 8.25 | 11.74 | 13.68 | PASS |
| Concurrent / end | 854.98 | 2578.98 | 2909.95 | FAIL |
| Concurrent / full | 774.70 | 2186.45 | 2316.80 | FAIL |
| Concurrent / deterministic | 17.64 | 26.51 | 33.61 | PASS |
| Five tenants / end | 1092.96 | 2272.72 | 2384.86 | FAIL |
| Five tenants / full | 872.48 | 2172.24 | 2288.90 | FAIL |
| Five tenants / deterministic | 14.64 | 19.80 | 25.12 | PASS |

## Interpretation and checks

The control had one analyzer cache miss and 733 hits. Presidio already ran off-loop, but invoked spaCy per field and rebuilt the anonymizer per inspection. Redaction dominated the warm control. The new path batches small payloads and bounds NLP workers. CEL now caches compiled source while reading current tenant policies on every call.

After optimization, redaction p95 was 2166.68 ms, residual p95 was 3.68 ms and audit append p95 was 12.61 ms. The deterministic metric still includes time waiting for the event loop during bursts. The gap from auth completion to first redaction had p95 1.71 ms. Audit completion to response finish had p95 0.86 ms. These intervals include scheduling. Inline ASGI middleware and async dependency factories remove task and thread handoffs before redaction. SQLite statements run serially and the fixture's advisory lock is a no-op. This does not measure PostgreSQL lock contention, RLS or live Redis Lua performance. The production transaction locks only the audit head read, chained event construction and insert.

- **PASS** Process peak RSS 246.09 MB through all runs against 1,500 MB. Peak traced Python allocations 5.00 MB in a separate repeat of the single-tenant bursts.
- **PASS** Every run returned the expected decisions, masking and upstream counts with zero 5xx or transport failures.
- **PASS** Unique audit IDs, contiguous sequences, verified chains and matching heads for every tenant.
- **PASS** One tenant admitted 16 calls at $1 then 12 at $7. The budget blocked 12 and the 60-call rate window blocked 16.

Run from the repository root with `uv run --locked --directory gateway python ../evals/load_test.py`.
