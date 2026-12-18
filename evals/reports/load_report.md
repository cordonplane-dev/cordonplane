# Offline gateway load report

One tenant, three consecutive bursts of 24, 24 and 48 concurrent calls. Nearest-rank latencies include both ASGI apps. Throughput excludes setup, model warmup and final audit verification.

| Calls | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: |
| 96 | 2295.14 | 5035.11 | 5084.31 | 9.16 |

## Invariants

- **PASS** Mixed reads, policy denials and PII masking
- **PASS** Budget ceiling ($100, 12 accepted and 12 denied in burst two)
- **PASS** Rate ceiling (60, 32 accepted and 16 denied in burst three)
- **PASS** No HTTP 5xx or transport failures
- **PASS** Unique contiguous sequences and one audit ID per call
- **PASS** verify_chain and latest hash

The offline fixture uses synchronous SQLite transactions and an in-memory fixed-window budget. PostgreSQL lock contention, Redis Lua execution and network latency require separate live testing.
