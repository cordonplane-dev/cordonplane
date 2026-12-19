# Offline gateway load report

One tenant, three consecutive bursts of 24, 24 and 48 concurrent calls. Nearest-rank latencies include both ASGI apps. Throughput excludes setup, model warmup and final audit verification.

| Calls | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: |
| 96 | 2721.79 | 7236.47 | 7332.00 | 7.07 |

## Pipeline and memory targets

| Sample | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: |
| Gateway excluding upstream (96) | 2590.77 | 7010.24 | 7062.01 |
| Mock upstream HTTP wait (60) | 237.88 | 997.29 | 1328.80 |

- **FAIL** Pipeline p95 7010.24 ms against 50 ms.
- **PASS** Peak process RSS 239.21 MB against 1.5 GB (1,500 MB).
- Peak traced Python allocations during repeated bursts were 6.10 MB.

Pipeline time subtracts each request's HTTP wait before ranking. It includes queueing, redaction, policy, budget, audit and response work. Denials have zero upstream wait. The timing pass runs without allocation tracing. The second pass repeats all bursts with tracemalloc. RSS uses the process high-water mark through both passes, including model loading and tracing overhead. Telemetry export is disabled.

## Invariants

- **PASS** Mixed reads, policy denials and PII masking
- **PASS** Budget ceiling ($100, 12 accepted and 12 denied in burst two)
- **PASS** Rate ceiling (60, 32 accepted and 16 denied in burst three)
- **PASS** No HTTP 5xx or transport failures
- **PASS** Unique contiguous sequences and one audit ID per call
- **PASS** verify_chain and latest hash
- **PASS** Every call measured and 60 upstream waits recorded
- **PASS** Repeated burst invariants with allocation tracking

The offline fixture uses synchronous SQLite transactions and an in-memory fixed-window budget. PostgreSQL lock contention, Redis Lua execution and network latency require separate live testing.
