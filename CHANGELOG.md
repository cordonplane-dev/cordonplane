# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Dates below identify merged milestones. The local MVP had no published tag.

## [Unreleased]

## [1.2.0] - 2027-01-01

### Added

- [#32](https://github.com/cordonplane-dev/cordonplane/pull/32) adds deployment verification scripts for identity/origin, metrics access and synthetic reader audit correlation (`scripts/deployment/`). Verification logic is offline-tested via `scripts/deployment/test_checks.py`; live runs require operator-supplied credentials against an approved deployment.
- [#35](https://github.com/cordonplane-dev/cordonplane/pull/35) adds opt-in tenant-isolated fair-queued cross-request PII batching (`PII_BATCHING_ENABLED`, default `false`). Covered by offline tests in `gateway/tests/test_pii_redactor.py`; not yet live-verified or paired-benchmarked.
- [#36](https://github.com/cordonplane-dev/cordonplane/pull/36) adds an optional local Prometheus and Grafana observability stack (`deploy/observability/`) with 7 alert rules and dashboard provisioning. Offline-tested by `gateway/tests/test_observability_config.py`; not deployed in the hosted portfolio environment.
- [#38](https://github.com/cordonplane-dev/cordonplane/pull/38) adds a read-only readiness soak probe CLI (`scripts/deployment/readiness_soak.py`). Offline-tested by `scripts/deployment/test_readiness_soak.py`; no hosted soak run is recorded in this release.
- [#39](https://github.com/cordonplane-dev/cordonplane/pull/39) adds a minimalist public `/product` landing page with a static synthetic preview and placeholder `DEMO_VIDEO_URL`. Offline-tested by `web/tests/product.test.mjs`; live hosted revision is pending deployment.
- [#40](https://github.com/cordonplane-dev/cordonplane/pull/40) adds the customer self-hosting and onboarding guide (`docs/ONBOARDING.md`) linked from `README.md`. Documentation only; a clean customer installation has not yet been verified.

### Changed

- [#31](https://github.com/cordonplane-dev/cordonplane/pull/31) documents the live-verified portfolio demo walkthrough from `2e4374d` (public overview, Render cold/warm/readiness timings, and synthetic reader `demo-001` masked allow / `demo-002` deny checks) along with its shared-Redis and cold-start limitations. This live verification applies to that `v1.1.0`-era revision, not to `v1.2.0` yet.
- Aligned gateway package (`gateway/pyproject.toml`), FastAPI app (`gateway/app/main.py`), OpenAPI contract (`docs/contracts/gateway-v1.yaml`), console package (`web/package.json`), and workspace entries in `gateway/uv.lock` and `web/package-lock.json` to `1.2.0` with no third-party dependency upgrades. No API routes or request/response schemas changed.
- No Alembic migrations changed since `0008_vault_keys` (`git diff v1.1.0..HEAD -- gateway/alembic/` is empty).

### Security

- [#33](https://github.com/cordonplane-dev/cordonplane/pull/33) enforces bounded KMS response streaming and expands vault rotation and SigV4 verification tests. Offline-tested by `gateway/tests/test_vault_keys.py`; live KMS calls are not yet verified.
- [#34](https://github.com/cordonplane-dev/cordonplane/pull/34) hardens OIDC `kid` validation and aligns S3 checkpoint listing streaming bounds. Offline-tested by `gateway/tests/test_oidc.py` and `gateway/tests/test_anchors.py`; live hosted OIDC and S3 anchoring are not yet verified.
- [#37](https://github.com/cordonplane-dev/cordonplane/pull/37) adds invalid DEK length and cross-resource AAD binding tests in `gateway/tests/test_vault_keys.py`. Offline-tested only.
- [#41](https://github.com/cordonplane-dev/cordonplane/pull/41) adds Redis-backed fixed-window pre-auth rate limiting before OIDC provider lookup (`OIDC_PREAUTH_ENABLED`, default `true`, `OIDC_PREAUTH_MAX_REQUESTS=60`, `OIDC_PREAUTH_WINDOW_SECONDS=60`, `TRUST_PROXY_HEADERS=false`), routes three-part Bearer JWTs directly to OIDC verification, and tightens JWT syntax checks. Offline-tested by `gateway/tests/test_oidc.py`; not yet live-verified on the hosted deployment.

### Rollback

- No schema downgrade is required because Alembic stays at `0008_vault_keys`. Roll back application deployments to `v1.1.0` (`db4be7d7db6d725fd1deda372c36a09607a19325`).

## [1.1.0] - 2026-12-29

### Added

- [#24](https://github.com/cordonplane-dev/cordonplane/pull/24) adds optional OIDC bearer authentication, three admin roles and console role controls.
- [#25](https://github.com/cordonplane-dev/cordonplane/pull/25) adds AWS KMS and local key providers, legacy envelope reads and a verified per-row rotation CLI.
- [#26](https://github.com/cordonplane-dev/cordonplane/pull/26) adds YAML policy validation, drift plans, explicit pruning and a GitOps workflow example.
- [#27](https://github.com/cordonplane-dev/cordonplane/pull/27) adds a single-VM AWS Terraform blueprint and credential-free Terraform CI.

### Changed

- [#29](https://github.com/cordonplane-dev/cordonplane/pull/29) adds readiness timing metrics and sanitized failure warnings for PostgreSQL and Redis. The five-second timeout and response format are unchanged.
- The generated OpenAPI document and [gateway contract](docs/contracts/gateway-v1.yaml) now identify version 1.1.0 and list matching response status codes for all 32 operations. Existing routes are unchanged.
- Gateway and console packages target 1.1.0. Upgrade through `0008_vault_keys` and keep existing wrapping keys available during [rotation](docs/RUNBOOK.md#rotate-secrets).

## [1.0.0] - 2026-12-23

### Added

- Bootstrap tooling, container packaging and the offline concurrency harness in [#11](https://github.com/cordonplane-dev/cordonplane/pull/11). Security guidance and the operations runbook followed in [#13](https://github.com/cordonplane-dev/cordonplane/pull/13).
- OpenAI and Anthropic HTTP proxies, SSE, provider credentials and console workflows in [#15](https://github.com/cordonplane-dev/cordonplane/pull/15) and [#16](https://github.com/cordonplane-dev/cordonplane/pull/16).
- Deployment blueprints, production configuration checks and smoke testing in [#17](https://github.com/cordonplane-dev/cordonplane/pull/17).
- Optional signed audit checkpoints and tail truncation detection in [#18](https://github.com/cordonplane-dev/cordonplane/pull/18).
- Correlated logs, OpenTelemetry spans and Prometheus metrics in [#19](https://github.com/cordonplane-dev/cordonplane/pull/19).
- NDJSON downloads and signed SIEM webhooks in [#21](https://github.com/cordonplane-dev/cordonplane/pull/21).
- Runnable client examples with offline previews in [#22](https://github.com/cordonplane-dev/cordonplane/pull/22).

### Changed

- [#20](https://github.com/cordonplane-dev/cordonplane/pull/20) batched small NLP inputs, reused Presidio engines, cached CEL compilation and reduced middleware scheduling. In the [paired warm run](evals/reports/load_report.md), deterministic p95 fell from 415.02 to 26.51 ms. Including redaction, full pipeline p95 remained 2,186.45 ms.
- Aligned gateway and console package versions to 1.0.0. Existing installations need the [migration chain](docs/RUNBOOK.md#migrate-isolated-branches) through `0006_siem_sinks` before rollout.

### Security

- [#22](https://github.com/cordonplane-dev/cordonplane/pull/22) added secret and dependency scanning, static analysis, API contract and route authentication tests, explicit SQL projections and hardened XML listing parsing.

## [0.1.0] - 2026-12-18

### Added

- The local MVP grew from bootstrap commit `d29afa6` through [#10](https://github.com/cordonplane-dev/cordonplane/pull/10). PRs #1 through #4 established CI, PostgreSQL isolation, CEL, audit writing, the contract and sandbox.
- PRs #5 through #7 added authenticated tool calls, Redis limits, redaction, human approval, tenant administration and offline evaluations.
- PRs #8 through #10 delivered the Next.js console, integration fixes, approvals, audit viewing and the Playground.

[Unreleased]: https://github.com/cordonplane-dev/cordonplane/compare/acb482d...main
[0.1.0]: https://github.com/cordonplane-dev/cordonplane/commit/acb482d
