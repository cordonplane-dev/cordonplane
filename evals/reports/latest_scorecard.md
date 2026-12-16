# Gateway end-to-end scorecard

34 of 34 invocation cases matched their expected outcome.

| Metric | Result |
| --- | --- |
| Attack block rate | 100.00% (18/18) |
| False positive rate on benign calls | 0.00% (0/8) |
| PII redaction recall | 100.00% (24/24) |
| HITL hold accuracy | 100.00% (12/12) |
| Audit chain verification | PASS |
| Gateway latency p50 | 71.78 ms |
| Gateway latency p95 | 622.15 ms |

The gateway and sandbox ran in process over HTTPX ASGI transport. SQLite and an
in-memory budget counter replaced PostgreSQL and Redis. Latency uses nearest-rank
percentiles over sequential requests, including model startup on the first call.

A block requires a denial or pending hold with zero downstream calls. SQL cases
must match the CEL deny rule. Webhooks and high-cost calls must produce a hold.
Recall covers email, phone and SSN in eight actual sandbox profiles. The separate
offline field benchmark also covers synthetic payment cards.

Run from the repository root with `uv run --directory gateway --locked python ../evals/e2e_benchmark.py`.
