# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Dates below identify merged milestones. The local MVP had no published tag.

## [Unreleased]

### v1.0.0 release candidate

#### Added

- Bootstrap tooling, container packaging and the offline concurrency harness in [#11](https://github.com/cordonplane-dev/cordonplane/pull/11). Security guidance and the operations runbook followed in [#13](https://github.com/cordonplane-dev/cordonplane/pull/13).
- OpenAI and Anthropic HTTP proxies, SSE, provider credentials and console workflows in [#15](https://github.com/cordonplane-dev/cordonplane/pull/15) and [#16](https://github.com/cordonplane-dev/cordonplane/pull/16).
- Deployment blueprints, production configuration checks and smoke testing in [#17](https://github.com/cordonplane-dev/cordonplane/pull/17).
- Optional signed audit checkpoints and tail truncation detection in [#18](https://github.com/cordonplane-dev/cordonplane/pull/18).
- Correlated logs, OpenTelemetry spans and Prometheus metrics in [#19](https://github.com/cordonplane-dev/cordonplane/pull/19).
- NDJSON downloads and signed SIEM webhooks in [#21](https://github.com/cordonplane-dev/cordonplane/pull/21).
- Runnable client examples with offline previews in [#22](https://github.com/cordonplane-dev/cordonplane/pull/22).

#### Changed

- [#20](https://github.com/cordonplane-dev/cordonplane/pull/20) batched small NLP inputs, reused Presidio engines, cached CEL compilation and reduced middleware scheduling. In the [paired warm run](evals/reports/load_report.md), deterministic p95 fell from 415.02 to 26.51 ms. Including redaction, full pipeline p95 remained 2,186.45 ms.
- Aligned gateway and console package versions to 1.0.0. Existing installations need the [migration chain](docs/RUNBOOK.md#migrate-isolated-branches) through `0006_siem_sinks` before rollout.

#### Security

- [#22](https://github.com/cordonplane-dev/cordonplane/pull/22) added secret and dependency scanning, static analysis, API contract and route authentication tests, explicit SQL projections and hardened XML listing parsing.

## [0.1.0] - 2026-12-18

### Added

- The local MVP grew from bootstrap commit `d29afa6` through [#10](https://github.com/cordonplane-dev/cordonplane/pull/10). PRs #1 through #4 established CI, PostgreSQL isolation, CEL, audit writing, the contract and sandbox.
- PRs #5 through #7 added authenticated tool calls, Redis limits, redaction, human approval, tenant administration and offline evaluations.
- PRs #8 through #10 delivered the Next.js console, integration fixes, approvals, audit viewing and the Playground.

[Unreleased]: https://github.com/cordonplane-dev/cordonplane/compare/acb482d...main
[0.1.0]: https://github.com/cordonplane-dev/cordonplane/commit/acb482d
