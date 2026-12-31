# CordonPlane v1.1.0

**A multi-tenant security gateway for AI agents, tools and language models.** CordonPlane checks who is calling, what the tenant permits and how much the request could cost before it contacts an upstream service.

With the demo policies, a support agent can read a customer profile with sensitive fields masked. The same agent gets a denial for an unapproved SQL query and must wait for a human to approve the simulated webhook. For model requests, the agent uses a gateway key while CordonPlane keeps the provider credential in an encrypted vault.

[Quickstart](#native-quickstart) · [Self-hosting and onboarding](docs/ONBOARDING.md) · [Client examples](examples/README.md) · [Changelog](CHANGELOG.md) · [Release checklist](docs/RELEASE.md) · [Playground](#try-the-four-playground-scenarios) · [HTTP API](#http-api) · [LLM setup](#provider-vault-and-http-llm-proxy) · [Benchmarks](#measured-results) · [Threat model](docs/SECURITY.md) · [Runbook](docs/RUNBOOK.md) · [Deployment](docs/DEPLOYMENT.md)

## Explore the live demo

A 3-minute walkthrough video is planned.

Open the [portfolio console](https://cordonplane-console.vercel.app) and select **Overview**. No sign-in is required. Leave **Connect admin** closed. The dashes in the tenant cards mean the data is private.

- **Service health** shows live checks for the gateway, PostgreSQL and Redis. After an idle period, the first health check took about 93 seconds in one test. The next took 0.32 seconds.
- **Security benchmark** shows results from an offline test run. The latency figures there describe that run.

In a separate authenticated test, the same reader requested two synthetic profiles. The gateway denied `demo-002` (HTTP 403) and returned `demo-001` (HTTP 200) with email, phone and SSN masked. Both decisions appeared in the audit log.

See the [deployment notes](docs/DEPLOYMENT.md#personal-portfolio-demo) for timing details and limitations. To try the broader set of Playground policies, follow the [local quickstart](#native-quickstart).

## New in v1.1.0

| Operator task | Where to start |
| --- | --- |
| Give reviewers limited access | An administrator [configures OIDC role mappings](docs/RUNBOOK.md#tenant-access-and-policy-rollout). Reviewers sign in with their own viewer or operator JWT. Keep the admin key private. |
| Rotate vault keys | [Local and AWS KMS providers](gateway/app/core/keys.py) wrap per-secret data keys. [Preview and rotate](docs/RUNBOOK.md#rotate-secrets) provider and SIEM rows without replacing the underlying secrets. |
| Review policy drift | [Validate, plan and apply YAML bundles](docs/GITOPS.md) using the gateway CEL compiler. Deletion requires explicit pruning. |
| Prepare a Linux host | The [single-VM Terraform blueprint](infra/terraform/README.md) prepares EC2 for production Compose and Caddy. Operators supply DNS, managed data services and secrets. |

Existing deployments must upgrade through `0008_vault_keys`. Review the [release checklist](docs/RELEASE.md) before deploying or tagging.

## What v1 covers

The Next.js console lets tenant administrators manage CEL policies, review high-risk tool calls, rotate provider credentials and investigate audit events. Agents use HTTP endpoints for MCP tools and OpenAI or Anthropic requests, including streamed model responses.

Each tenant has an HMAC-SHA256 audit chain in PostgreSQL. Operators can publish signed checkpoints to independent storage, stream selected records as NDJSON and forward signed events to a SIEM. JSON logs, Prometheus metrics and optional OpenTelemetry traces help diagnose failures. The [deployment guide](docs/DEPLOYMENT.md) covers the [Render blueprint](render.yaml) and [single-host Caddy setup](deploy/docker-compose.prod.yml).

## Choose a starting point

| Goal | What you need | Where to start |
| --- | --- | --- |
| Check the gateway without external services | Python 3.12 and uv | [Offline tests](#verification) |
| Try an approval and inspect its audit trail | PostgreSQL, Redis, the sandbox and the console | [Native quickstart](#native-quickstart) |
| Integrate an agent | A tenant gateway key and a matching policy | [HTTP API](#http-api) |
| Route model traffic | A tenant admin, a provider credential and a scoped policy | [Provider vault](#provider-vault-and-http-llm-proxy) |

The demo uses synthetic tools. The offline tests use simulated model providers. **Sending a request through a configured OpenAI or Anthropic account can incur charges.**

## How requests move through the gateway

```mermaid
flowchart TD
    A[Agent with a tenant gateway key] --> B[Authenticate and validate]
    B -->|Tool invocation| C[Check identity and redact arguments]
    B -->|Model request| D[Load tenant credential and redact messages]
    C --> E[Evaluate tenant CEL policies]
    D --> E
    E -->|Deny or no match| Z[Append signed tenant audit event]
    E -->|Tool allowed| F[Check destination and approval requirements]
    F -->|Hold| H[Return 202 and queue for human review]
    H --> Z
    H --> I[Admin approves or rejects]
    I --> Z
    I -.->|Agent replays approved request once| A
    F -->|Cleared| J[Reserve rate and cost budget in Redis]
    E -->|Model allowed| J
    J -->|Limit reached| Z
    J -->|Tool| K[Call sandbox and redact result]
    J -->|Model| L[Relay JSON or SSE and settle token cost]
    K --> Z
    L --> Z
    Z --> M[Admin console and audit verification API]
    Z -->|After commit| N[Best-effort SIEM delivery]
    M -->|On request| O[NDJSON export]
    M -->|Explicit publication| P[Signed external checkpoint]
```

| Behavior | Tool invocation | Model request |
| --- | --- | --- |
| Destination | Three allowlisted HTTP tools in the [MCP sandbox](mcp-sandbox/README.md) | OpenAI Chat Completions or Anthropic Messages |
| Identity | Tenant, actor and role in the body must match the authenticated key | The gateway derives identity from the key |
| Redaction | Tool arguments before policy evaluation and results before return | Inbound text and tool arguments. Provider output passes through without PII filtering |
| Human approval | External webhook or estimated cost above the threshold | No approval queue on these routes |
| Cost | Caller supplies `estimated_cost_usd` | Gateway estimates an upper bound, then settles against reported usage when available |
| Response | JSON with decision and audit ID for completed, denied or held calls | Provider-compatible JSON or incremental server-sent events (SSE) |

The sandbox also exposes an MCP transport at `/mcp`. The [gateway tool client](gateway/app/proxy/client.py) uses the sandbox's HTTP tool routes. Authentication and request validation can stop a call before an invocation event exists.

## Native quickstart

Use Git, uv, Python 3.12, Node.js 24, npm and curl. Run the commands from the repository root. Windows PowerShell users can substitute `npm.cmd` and `npx.cmd` if script execution is restricted.

| Service | Native development | Optional Compose setup |
| --- | --- | --- |
| Admin console | [localhost:3000](http://localhost:3000) | `localhost:3000` |
| Gateway | [127.0.0.1:8001](http://127.0.0.1:8001/docs) | `127.0.0.1:8000` |
| Synthetic sandbox | [127.0.0.1:8000](http://127.0.0.1:8000/docs) | `127.0.0.1:8001` |

**Send gateway keys only to the gateway.** The two setups reverse the API ports. All examples below use native ports.

### 1. Install dependencies

```sh
uv sync --directory gateway --locked --group dev
npm --prefix web ci
uv run --directory gateway --locked python -c "from pathlib import Path; p=Path('../.env'); p.exists() or p.write_bytes(Path('../.env.example').read_bytes())"
```

The last command creates the private root `.env` from [the template](.env.example) only when the file is missing.

### 2. Configure a development environment

Follow the [database and Redis provisioning guide](docs/RUNBOOK.md#provision-a-development-branch). The demo requires a development database and Redis. You can leave model providers unconfigured.

| Setting | Purpose |
| --- | --- |
| `APP_ENV` | Set to `development` for demo seeding. |
| `DATABASE_URL` | Pooled PostgreSQL connection for the restricted `cordon_app` role with `NOBYPASSRLS`. |
| `DATABASE_ADMIN_URL` | Direct owner connection to the same branch for migrations and seeding. |
| `REDIS_URL`, `REDIS_KEY_PREFIX` | Redis TLS connection and a separate namespace for each developer. |
| `MASTER_ENCRYPTION_KEY`, `HMAC_SIGNING_SECRET` | Independent secrets for key wrapping and signing. Keep both stable and private. |
| `PII_SPACY_MODEL` | Use the bundled `en_core_web_sm` model. |
| `REQUESTS_PER_MINUTE`, `DAILY_BUDGET_USD` | Shared tenant limits, initially 60 requests per minute and $100 per UTC day. |
| `HITL_THRESHOLD_USD`, `HITL_TTL_MINUTES` | Tool approval threshold and expiry, initially $10 and 15 minutes. |
| `LLM_MAX_TOKENS` | Maximum output tokens per model call, initially 4096. |

For a different gateway address, set `NEXT_PUBLIC_GATEWAY_URL` using the [web template](web/.env.example) and restart the console. Set `CORS_ALLOWED_ORIGINS` to the browser origins you allow. Everything under `NEXT_PUBLIC_*` is browser-visible.

### 3. Migrate and seed

Run these commands in a private terminal. The [seed script](scripts/seed_demo.py) prints the tenant UUID and newly issued **Admin** and **Agent** keys. Save them securely. Rerunning the script cannot recover existing keys or replace revoked ones.

```sh
uv run --directory gateway --locked alembic upgrade head
uv run --directory gateway --locked python ../scripts/seed_demo.py
```

### 4. Start the services

Run each line in a separate terminal from the repository root.

```sh
uv run --directory gateway --locked uvicorn server:app --app-dir ../mcp-sandbox --host 127.0.0.1 --port 8000
uv run --directory gateway --locked uvicorn app.main:app --host 127.0.0.1 --port 8001
npm --prefix web run dev
```

Open [readiness](http://127.0.0.1:8001/readyz). Expect `{"database":"ok","redis":"ok"}`. A 503 identifies the unavailable dependency. See the [startup checks](docs/RUNBOOK.md#configure-and-start-natively). The Playground exercise below also checks sandbox connectivity.

### Try the four Playground scenarios

Open the [console](http://localhost:3000) and select **Connect admin** with the Admin key. In [Playground](http://localhost:3000/playground), enter the separate Agent key, the printed tenant UUID, actor `demo` and role `reader`.

**Selecting a preset sends a live request.** These outcomes assume the original [demo policies](scripts/seed_demo.py), available budget and the [synthetic sandbox](mcp-sandbox/README.md).

| Preset | Expected response | What to inspect |
| --- | --- | --- |
| PII Redaction Test | 200 | The email, phone and SSN are masked. Each has a count of one in `pii_redaction`. |
| SQL Exfiltration Block | 403 | The decision reason is `matched_deny`. The query never reaches the sandbox. |
| Benign Allowed Tool Call | 200 | The permitted `SELECT * FROM customers` query returns a screened fixture row. |
| HITL Hold & Replay Test | 202 | The response contains a pending approval ID and expiry. The webhook has not run. |

For the pending webhook, select **Review in HITL Queue**. Check the actor, redacted arguments and expiry before choosing **Approve**. In the same tab, select **Back to playground** and **Replay Approved Call**. A successful replay returns HTTP 200 with `simulated: true` and `delivered: false`. The sandbox sends no external traffic.

Open [Audit Log](http://localhost:3000/audit) and look for `hitl_hold`, `hitl_approve` and `allow` for the webhook. Select **Verify Hash Chain** to check the retained events. The [threat model](docs/SECURITY.md) explains why a valid chain alone cannot rule out missing recent events.

### Invoke and verify with curl

Supply `CORDON_TENANT_ID`, `CORDON_AGENT_KEY` and `CORDON_ADMIN_KEY` through a secret manager in a private shell. The examples pass headers through standard input and target native gateway port **8001**.

**Bash on macOS or Linux**

```bash
printf 'X-API-Key: %s\n' "$CORDON_AGENT_KEY" | curl -sS -H @- -H 'Content-Type: application/json' \
  --data '{"tenant_id":"'"$CORDON_TENANT_ID"'","actor_id":"demo","actor_role":"reader","tool_name":"get_customer_profile","arguments":{"customer_id":"demo-001"},"environment":"test","estimated_cost_usd":0.25}' \
  http://127.0.0.1:8001/v1/mcp/invoke
printf 'X-API-Key: %s\n' "$CORDON_ADMIN_KEY" | curl -sS -H @- -X POST http://127.0.0.1:8001/v1/admin/audit/verify
```

**Windows PowerShell**

```powershell
$body = @{
    tenant_id = $env:CORDON_TENANT_ID
    actor_id = 'demo'
    actor_role = 'reader'
    tool_name = 'get_customer_profile'
    arguments = @{ customer_id = 'demo-001' }
    environment = 'test'
    estimated_cost_usd = 0.25
} | ConvertTo-Json -Compress
@(
    'header = "X-API-Key: ' + $env:CORDON_AGENT_KEY + '"'
    'header = "Content-Type: application/json"'
    'data = "' + $body.Replace('"','\"') + '"'
) | curl.exe -sS --config - http://127.0.0.1:8001/v1/mcp/invoke
"X-API-Key: $env:CORDON_ADMIN_KEY" | curl.exe -sS -H '@-' -X POST http://127.0.0.1:8001/v1/admin/audit/verify
```

Expect masked profile fields, `pii_redaction` counts and an `audit_event_id`. Check `verified`, `anchor_status`, `event_count` and `chain_head_hash`. A valid internal chain can still have an unavailable checkpoint. Follow the [incident procedure](docs/RUNBOOK.md#respond-to-a-verification-alert) if verification fails.

## Optional container setup

On a host with Docker Compose, run the migration and demo seed steps on the host. Stop any native services using the same ports, then run `docker compose up --build` from the repository root.

[Compose](docker-compose.yml) publishes the gateway on **8000**, sandbox on **8001** and console on **3000**, all on loopback. The API ports are reversed from native development. Send keys only to the gateway. Compose uses external Neon and Upstash and waits for sandbox health, then gateway liveness.

[Docker CI](.github/workflows/docker-ci.yml) builds the [gateway](gateway/Dockerfile), [sandbox](mcp-sandbox/Dockerfile) and [standalone web](web/Dockerfile) images on Ubuntu for matching pull requests and main pushes. It checks non-root users and startup with placeholders. Cloud readiness and deployment require separate [operator controls](docs/SECURITY.md#deployment-boundaries).

## HTTP API

The [OpenAPI contract](docs/contracts/gateway-v1.yaml) defines request bodies, response schemas and errors. The native gateway also exposes [interactive API docs](http://127.0.0.1:8001/docs).

For protected `/v1/` routes, send exactly one gateway credential using `Authorization: Bearer <gateway-key>` or `X-API-Key: <gateway-key>`. Admin routes also accept an OIDC bearer JWT and enforce per-route roles. The model routes reject raw provider keys as gateway credentials.

| Access | Method and path | Result |
| --- | --- | --- |
| Scraper | `GET /metrics` | Prometheus text, with a separate bearer token when configured |
| Public | `GET /healthz` | Process liveness without database or Redis calls |
| Public | `GET /readyz` | PostgreSQL and Redis status, HTTP 503 if either fails |
| Agent | `POST /v1/mcp/invoke` | Tool result (200), pending approval (202) or denial (403) |
| Agent | `POST /v1/chat/completions` | OpenAI-compatible JSON or SSE |
| Agent | `POST /v1/messages` | Anthropic-compatible JSON or SSE |
| Admin | `GET /v1/admin/policies` | Tenant policies in evaluation order |
| Admin | `POST /v1/admin/policies` | Validate CEL and create a rule |
| Admin | `PATCH /v1/admin/policies/{policy_id}` | Update one or more non-null policy fields |
| Admin | `DELETE /v1/admin/policies/{policy_id}` | Remove a rule |
| Admin | `GET /v1/admin/hitl` | List approvals, optionally filtered by `status` |
| Admin | `POST /v1/admin/hitl/{approval_id}/approve` | Authorize one matching replay |
| Admin | `POST /v1/admin/hitl/{approval_id}/reject` | Reject a pending call |
| Admin | `GET /v1/admin/audit` | Newest events first, paginated with `limit` and `offset` |
| Admin | `POST /v1/admin/audit/anchor` | Publish a signed external checkpoint |
| Admin | `GET /v1/admin/audit/anchors` | Paginated publication receipts |
| Admin | `POST /v1/admin/audit/verify` | Chain and anchor status, event count and head hash |
| Admin | `GET /v1/admin/audit/export` | Stream an inclusive sequence range as NDJSON |
| Admin | `GET /v1/admin/siem` | List destinations, signing key suffixes and last delivery status |
| Admin | `POST /v1/admin/siem` | Register a public HTTPS destination and signing secret |
| Admin | `PATCH /v1/admin/siem/{id}` | Edit, pause, activate or rotate a sink |
| Admin | `DELETE /v1/admin/siem/{id}` | Remove a destination |
| Admin | `POST /v1/admin/siem/{id}/test` | Send a signed synthetic event, including to a paused sink |
| Admin | `GET /v1/admin/providers` | Credential metadata and final four key characters |
| Admin | `POST /v1/admin/providers` | Create or rotate a provider credential |
| Admin | `PATCH /v1/admin/providers/{id}` | Enable, disable or rotate a credential |
| Admin | `DELETE /v1/admin/providers/{id}` | Delete the tenant credential |

For a tool replay, submit the original request with `hitl_approval_id` or the `X-Approval-ID` header. If both are present, they must agree. Changing the payload, waiting past expiry or reusing a consumed approval prevents execution.

## Try a client offline

The [HTTPX examples](examples/README.md) print sanitized request previews with `--dry-run`. Run from the repository root after syncing gateway dependencies.

```sh
uv run --directory gateway --locked python ../examples/mcp_tool_example.py --dry-run
uv run --directory gateway --locked python ../examples/openai_proxy_example.py --dry-run --stream
uv run --directory gateway --locked python ../examples/anthropic_proxy_example.py --dry-run --stream
```

## Provider vault and HTTP LLM proxy

### Scope the policy first

The seeded demo policies cover the three sandbox tools. Model requests need a matching allow rule. Review broad rules before adding a credential because the same [CEL engine](gateway/app/policy/engine.py) evaluates both paths. An explicit denial overrides any allow. Invalid expressions, evaluation errors and no matching rule all deny execution.

For example, this policy permits a reader to use one OpenAI model within a token bound. Create it through [Policies](http://localhost:3000/policies) or send the JSON to `POST /v1/admin/policies`.

```json
{
  "name": "Reader summaries",
  "effect": "allow",
  "priority": 100,
  "enabled": true,
  "cel_expression": "action_type == 'llm_invoke' && actor_role == 'reader' && provider == 'openai' && model == 'gpt-4o-mini' && estimated_tokens <= 8192"
}
```

Policies can also inspect `stream`, `redaction_counts`, redacted `arguments` and `estimated_cost_usd`. Tool calls use `action_type == 'mcp_invoke'`.

### Configure a provider

1. Apply migrations. For local wrapping, keep `MASTER_ENCRYPTION_KEY` stable. It must decode from URL-safe Base64 to 32 bytes. Follow the [rotation procedure](docs/RUNBOOK.md#rotate-secrets) to retain access to older keys.
2. As a tenant admin, send `provider` (`openai` or `anthropic`), a write-only `api_key` and an optional non-secret `key_label` to `POST /v1/admin/providers`. Keep the provider key out of shell history, browser settings and logs. Use TLS outside loopback.
3. Check `GET /v1/admin/providers` for the ID, final four characters and active status. Each tenant has one credential per provider. Repeating POST rotates the key and preserves disabled status. Use PATCH with `{"is_active":true}` to re-enable it.

The [vault](gateway/app/llm/vault.py) generates a fresh AES-256-GCM data key per rotation and authenticates both layers against the tenant and provider. The [outbound client](gateway/app/llm/upstream.py) restricts destinations to the matching HTTPS origin at `api.openai.com` or `api.anthropic.com`, pins a validated public address for the connection and disables redirects.

### Send a model request

Use the **Agent gateway key**. The route selects the provider. The gateway injects upstream credentials and the Anthropic version header. Here is a request body for `POST /v1/chat/completions`.

```json
{
  "model": "gpt-4o-mini",
  "messages": [{"role": "user", "content": "Summarize the meeting in three bullets."}],
  "max_tokens": 128,
  "stream": false
}
```

For `POST /v1/messages`, choose an Anthropic model, configure a matching policy and supply `max_tokens`. OpenAI also accepts `max_completion_tokens` instead of `max_tokens`. Both paths support a single output. Media blocks are unsupported.

Set `stream` to `true` for SSE. OpenAI usage reporting defaults to enabled unless the request overrides it. Anthropic usage comes from `message_start` and `message_delta`. After streaming starts, an upstream interruption can arrive as an SSE error event.

### Budget and audit

The gateway reserves against the shared tenant Redis rate and USD limits using serialized input bytes plus framing overhead and the output cap. These are internal estimates in USD per million tokens, independent of provider invoices.

| Model | Input | Output |
| --- | ---: | ---: |
| `gpt-4o-mini` | 0.15 | 0.60 |
| `gpt-4o` | 2.50 | 10 |
| `claude-3-5-sonnet-20241022` | 3 | 15 |
| Other models | 100 | 500 |

Reported usage settles the reservation in microdollars. A rejected upstream request releases the USD hold. A completed response missing usage retains the estimate for missing counts. Interrupted streams use a bounded estimate when final usage is unavailable. Request counts are never refunded. The signed `llm_usage` field on tenant audit events records counts, estimated status, latency, cost and decision without prompts or provider secrets.

## Security invariants

| Property | Mechanism and source |
| --- | --- |
| Identity comes from the key | [Authentication](gateway/app/middleware/auth.py) resolves an active HMAC-SHA256 digest. The tool router checks tenant, actor and role. |
| Tenant data stays scoped | PostgreSQL migrations enable and force RLS for [policies and events](gateway/alembic/versions/0001_initial_rls_and_audit.py), [active-key lookup](gateway/alembic/versions/0002_tenant_api_keys.py), [holds](gateway/alembic/versions/0003_hitl_approvals.py), [provider credentials](gateway/alembic/versions/0004_provider_vault.py), [anchor receipts](gateway/alembic/versions/0005_audit_chain_anchors.py), [SIEM sinks](gateway/alembic/versions/0006_siem_sinks.py) and [OIDC providers](gateway/alembic/versions/0007_oidc.py). [Tenant sessions](gateway/app/core/db.py) set transaction-local context. Provision `cordon_app` with `NOBYPASSRLS`. |
| Deny overrides allow | [CEL](gateway/app/policy/engine.py) fails closed on errors or no match. [Redaction](gateway/app/pii/redactor.py) screens tool inputs and outputs. Model responses pass through unchanged. |
| Replay binds one invocation | [HITL](gateway/app/hitl/service.py) compares SHA-256 over the canonical original context. [Row locks](gateway/app/hitl/repository.py) serialize approval consumption. |
| Limits hold across workers | [Redis Lua](gateway/app/budget/enforcer.py) checks both limits and reserves requests and estimated spend atomically. |
| Proxy destination is constrained | [HTTP client](gateway/app/proxy/client.py) requires a known tool and exact allowed origin, rejects embedded credentials and disables redirects to limit SSRF. |
| Writers serialize per tenant | [Audit writer](gateway/app/audit/writer.py) takes `pg_advisory_xact_lock` before reading the head. Lock and append share one transaction, compatible with Neon PgBouncer transaction pooling. |
| Retained history is verifiable | [Chain verifier](gateway/app/audit/hash_chain.py) checks tenant, sequence, previous hash and HMAC-SHA256. Tail loss needs an independent checkpoint. |
| Browser keys are transient | [Console](web/src/app/console.tsx) and [Playground](web/src/app/playground/session.tsx) keep separate credentials in React memory. Reloading clears them. |

## Audit evidence and SIEM

**Verify Hash Chain** checks the retained history. Enable [external checkpoints](docs/RUNBOOK.md#publish-audit-checkpoints) to detect rollback below a signed sequence. Publication is manual or scheduled by an operator. Events written since the last checkpoint can still disappear without detection.

In **Audit Log**, **Export NDJSON** downloads the visible sequence range. For a larger export, use `GET /v1/admin/audit/export?format=ndjson&from_seq=1&to_seq=1000&limit=1000`. Results are oldest first and omit free-form actor, tool and usage data. Use them for correlation. Full chain verification requires the retained records.

**SIEM Webhooks** manages real HTTPS destinations. Delivery starts after commit and uses a bounded in-memory queue. Receivers should verify the timestamp and HMAC, deduplicate by event ID and check for sequence gaps. See [delivery and recovery](docs/RUNBOOK.md#operate-siem-webhooks).

## Gateway observability

The gateway emits JSON request logs by default. Set `LOG_LEVEL` or choose
`LOG_FORMAT=text` for local debugging. Use a short, opaque `X-Request-ID` to
correlate responses with logs. The gateway replaces missing or unsafe IDs.

`GET /metrics` exposes process-local Prometheus counters and histograms.
Set a dedicated `METRICS_AUTH_TOKEN` and send it as a bearer credential.
Without a token, development allows anonymous scraping and production returns
404. Keep the endpoint private and scrape each worker separately. Pipeline
time excludes upstream HTTP waits and includes local queueing.

Tracing is off by default. To enable OTLP/HTTP, set
`OTEL_EXPORTER_OTLP_ENDPOINT` to a trusted collector base URL. The gateway
appends `/v1/traces` and uses `OTEL_SERVICE_NAME` for the service identity.
Spans contain stage names and timings. Logs include authenticated tenant IDs,
so restrict log access and retention.

## Verification

[Security CI](.github/workflows/security-ci.yml) runs Gitleaks, Bandit, pip-audit and a production npm audit. [Gateway CI](.github/workflows/ci.yml) also runs [contract and authentication tests](gateway/tests/test_contract_and_auth_guards.py) and [network-blocked example previews](gateway/tests/test_examples.py).

From the repository root, install the gateway dependencies and run the checks below. The marker filter excludes live integration tests even when a private development configuration exists. The [LLM tests](gateway/tests/test_llm.py) use synthetic credentials and mocked HTTP responses.

```sh
uv sync --directory gateway --locked --group dev
uv run --directory gateway --locked ruff check .
uv run --directory gateway --locked mypy app
uv run --directory gateway --locked pytest -q -m "not integration"
uv run --directory gateway --locked python -m pytest -p no:asyncio -q ../mcp-sandbox
```

With an isolated development database and Redis namespace configured, run `uv run --directory gateway --locked pytest -v` to include live integration tests. These exercise tenant isolation, audit sequencing and Redis enforcement.

For the console, run the following after installing web dependencies.

```sh
cd web
npm run lint
npx tsc --noEmit
npm run build
cd ..
```

## Measured results

The [MCP scorecard](evals/reports/latest_scorecard.md) records **34 of 34 expected outcomes**. A block counts only when the gateway denies or holds a request without calling the downstream tool.

| Check | Recorded result |
| --- | --- |
| Attack cases blocked | 100.00% (18/18) |
| Benign calls incorrectly blocked | 0.00% (0/8) |
| Email, phone and SSN values masked across eight synthetic profiles | 100.00% (24/24) |
| Correct human approval holds | 100.00% (12/12) |
| Audit chain verification | Passed |
| Sequential gateway latency | p50 58.61 ms · p95 357.83 ms |

### PR #20 latency profile

The [offline load report](evals/reports/load_report.md) compares the same 96 synthetic inputs after warmup. These historical PR #20 results cover the MCP tool path with in-process HTTP, SQLite and an in-memory budget counter. Single-tenant bursts launched 24, 24 and 48 calls. The paired control used stage timers on `13c64af`. PR #19's earlier 7,010.24 ms full-pipeline p95 was a separate run.

| One tenant under concurrency | Before | After |
| --- | ---: | ---: |
| Deterministic p95 (ms) | 415.02 | 26.51 |
| Presidio stage p95 (ms) | 4,230.51 | 2,166.68 |
| Full pipeline p50 / p95 / p99 (ms) | 1,696.82 / 4,550.06 / 4,652.00 | 774.70 / 2,186.45 / 2,316.80 |
| End-to-end p95 (ms) | 4,684.29 | 2,578.98 |
| Requests per second | 10.54 | 16.73 |
| Peak RSS in comparison (MB) | 239.43 | 236.89 |

**The 50 ms target applies only to deterministic p95.** Full pipeline time excludes upstream HTTP wait. Deterministic time also excludes the entire Presidio stage, including worker wait. With NLP included, every workload exceeded 50 ms. There is no separate NLP target in the report.

| Warm workload | Deterministic p95 (ms) | Full p95 including NLP (ms) | End-to-end p95 (ms) |
| --- | ---: | ---: | ---: |
| Sequential | 11.74 PASS | 72.85 | 79.75 |
| One tenant, concurrent | 26.51 PASS | 2,186.45 | 2,578.98 |
| Five tenants, concurrent | 19.80 PASS | 2,172.24 | 2,272.72 |

The optimized gateway batches small payloads, bounds NLP workers, caches compiled CEL and reduces middleware handoffs. Redaction still dominates full latency. Five tenants admitted 88 calls versus 60 for one tenant because quotas are independent. The one-tenant run enforced the $100 budget and 60-call rate window. Chains verified with contiguous sequences and unique IDs. No 5xx or transport failures occurred. Across all runs peak RSS was **246.09 MB**, below the 1,500 MB ceiling.

Both reports use in-process HTTPX transport, SQLite and an in-memory budget counter. The MCP scorecard includes model startup. The load report excludes warmup for both sequential and concurrent runs. These measurements cover the synthetic tool path only. They do not measure LLM providers, live network latency, PostgreSQL contention or Redis performance.

To regenerate the tracked reports, run these commands and review the timing changes before committing.

```sh
uv run --directory gateway --locked python ../evals/e2e_benchmark.py
uv run --directory gateway --locked python ../evals/load_test.py
```

## Repository and technology

| Location | Responsibility |
| --- | --- |
| [gateway/app](gateway/app/) | Python, FastAPI, Pydantic and HTTPX for authentication, routing and tenant administration |
| [gateway/app/policy](gateway/app/policy/) and [gateway/app/pii](gateway/app/pii/) | CEL rules and Presidio with spaCy for sensitive data detection |
| [gateway/app/llm](gateway/app/llm/) | Credential envelopes, provider adapters, streamed usage and cost accounting |
| [gateway/alembic](gateway/alembic/) | PostgreSQL migrations, tenant policies and append-only audit enforcement |
| [mcp-sandbox](mcp-sandbox/) | Synthetic customer profiles, fixed read-only SQL and simulated webhooks |
| [web](web/) | Next.js, React and TypeScript for the overview, policy editor, approval queue, audit log and Playground |
| [examples](examples/) | [MCP tool](examples/mcp_tool_example.py), [OpenAI](examples/openai_proxy_example.py) and [Anthropic](examples/anthropic_proxy_example.py) clients with offline previews |
| [scripts](scripts/) and [evals](evals/) | Demo seeding, attack cases, load tests and recorded reports |
| [docs](docs/) | API contract, threat model and operator runbook |

## Contributing and roadmap

Start from the latest `main` in [cordonplane-dev/cordonplane](https://github.com/cordonplane-dev/cordonplane). Create a feature branch, run the relevant checks and submit a [pull request](.github/pull_request_template.md) for review. Follow [CODEOWNERS](.github/CODEOWNERS) and the required checks before merging. Do not push directly to `main`.

[Gateway CI](.github/workflows/ci.yml), [web CI](.github/workflows/web-ci.yml) and [Docker CI](.github/workflows/docker-ci.yml) cover the application checks and container builds. [External audit head anchoring](docs/RUNBOOK.md#publish-audit-checkpoints) is opt-in. Use the [release checklist](docs/RELEASE.md) to verify a candidate before tagging.

## Future Enterprise V2

Canary model routing, SAML SSO, SCIM provisioning, multi-region high availability and commercial billing remain unbuilt.

## Co-creators

| Co-creator | Contributions |
| --- | --- |
| [Laxmiranjan Sahu (@laxmi2577)](https://github.com/laxmi2577) | Gateway core, tenant isolation, CEL policies, redaction and approval services, audit and budget enforcement, provider vault, LLM proxy and gateway CI |
| [Santosh Kumar Paital (@SANTOSHPAITAL)](https://github.com/SANTOSHPAITAL) | API contract, MCP sandbox, admin console, approval and audit interfaces, Playground, demo tooling, load harness, container packaging and security documentation |

CordonPlane is released under the [MIT License](LICENSE).
