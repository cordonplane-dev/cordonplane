# CordonPlane

CordonPlane is a security gateway for AI agents that call tools through the Model Context Protocol (MCP). It checks who is calling, which tools their tenant permits, and how much the call is estimated to cost. It screens arguments and results for sensitive data and records decisions in a tenant-specific audit log.

For example, a support agent can look up a customer profile while receiving placeholders for the customer's email, phone number, and Social Security number. If the agent then tries to send that profile to an external webhook, the gateway holds the request for human review before contacting the tool.

[Admin console](#admin-console) · [API contract](docs/contracts/gateway-v1.yaml) · [Local sandbox](mcp-sandbox/README.md) · [Security scorecard](evals/reports/latest_scorecard.md) · [Evaluation dataset](evals/datasets/mcp_attack_suite.jsonl) · [MIT license](LICENSE)

## Choose a setup

| Goal | Start here | Gateway | Sandbox |
| --- | --- | --- | --- |
| Check redaction, policy decisions and audit integrity without cloud credentials | [Security benchmark](#end-to-end-security-benchmark) and [concurrency check](#check-concurrency-offline) | In process | In process |
| Develop services in separate terminals | [Windows setup](#run-locally-on-windows) | [Port 8001](http://127.0.0.1:8001/docs) | [Port 8000](http://127.0.0.1:8000/docs) |
| Inspect the container deployment | [Compose services](#container-services-and-remote-ci) | [Port 8000](http://127.0.0.1:8000/docs) | [Port 8001](http://127.0.0.1:8001/docs) |

Both live setups serve the [admin console](http://localhost:3000) on port 3000.
Run one setup at a time. Check the gateway port before sending an API key.

## How a tool call works

1. **Authenticate the caller.** The gateway accepts a bearer token or an `X-API-Key` header. It looks up the key's HMAC-SHA256 digest and checks the tenant, actor, and role against the request. Every response carries an `X-Request-ID`.
2. **Screen the arguments.** Microsoft Presidio and custom recognizers replace sensitive values in nested JSON, including emails, phone numbers, SSNs, card numbers, bearer tokens, and common API key formats.
3. **Evaluate tenant policies.** PostgreSQL row-level security scopes policy reads to the tenant. The Common Expression Language (CEL) engine evaluates enabled rules against the screened arguments in priority order, breaking ties by rule ID. A matching deny overrides any allow. Missing matches, invalid expressions, and evaluation errors all deny execution. The gateway also checks the upstream origin and tool name against allowlists.
4. **Check for human approval.** External webhooks and calls above the configured cost threshold return a pending hold. The gateway stores redacted arguments and a SHA-256 digest of the original request. A changed payload, an expired hold, or a second use of an approval fails the replay check.
5. **Reserve the budget.** An atomic Redis script checks the tenant's minute and daily limits before forwarding the request. Redis failures block execution. The gateway refunds confirmed connection failures and sandbox validation rejections. A read timeout retains the reservation because execution may already have occurred.
6. **Screen the result and record the decision.** The gateway redacts the tool output and returns the audit event ID. A transaction-scoped PostgreSQL advisory lock serializes each tenant's audit writes. Each event links to its predecessor through an HMAC-SHA256 digest.

The audit table rejects updates and deletes. The [chain verifier](gateway/app/audit/hash_chain.py) can also detect a missing tail when given a trusted head hash stored separately.

## Container services and remote CI

The [native Windows setup](#run-locally-on-windows) needs no container runtime.
GitHub Actions runs [Docker CI](.github/workflows/docker-ci.yml) on `ubuntu-latest`
for pull requests targeting `main` and pushes to `main` that change a service,
Dockerfile, ignore file, Compose configuration, dashboard scorecard or the workflow itself.
Open the pull request's **Checks** tab and select **docker-ci** to see the build and startup results.

| Service | Image | What CI checks after startup |
| --- | --- | --- |
| [MCP sandbox](mcp-sandbox/Dockerfile) | Python 3.12 with the mock tools | `GET /openapi.json` on port 8001 |
| [Gateway](gateway/Dockerfile) | Python 3.12 with locked dependencies and the English spaCy model | `GET /healthz` on port 8000 |
| [Admin console](web/Dockerfile) | Node.js 24 with Next.js standalone output | `GET /` on port 3000 |

CI validates Compose, builds all three images, checks that each service runs
with a nonzero user ID and shuts down the stack after testing. It uses placeholder
settings. A passing build leaves Neon and Upstash connectivity untested.

The [Compose file](docker-compose.yml) publishes all three ports on loopback.
The gateway calls the sandbox internally at `http://mcp-sandbox:8000` and uses
the restricted database connection. The migration owner credentials stay on the
host. The sandbox bypasses gateway policies and returns raw synthetic data.
Send authenticated requests only to the gateway.

## Seed the demo tenant

For either live setup, [configure PostgreSQL and Redis](#connect-postgresql-and-redis)
in the private root `.env`. Set `APP_ENV=development`, use a dedicated Redis
prefix and point both Neon URLs at the same development branch. Run the
following from the repository root against that branch before using the demo.

```powershell
uv run --directory gateway --locked alembic upgrade head
uv run --directory gateway python ../scripts/seed_demo.py
```

Run the seed command in a private terminal. It displays the tenant UUID and each
new key once after commit. Only HMAC digests and digest prefixes go into the key
table. Repeating the command preserves existing policies by name and leaves
existing keys, including revoked keys, alone.

Once the services are running, check readiness on [Windows](http://127.0.0.1:8001/readyz)
or [the Compose host](http://127.0.0.1:8000/readyz). Expect HTTP 200 with
`{"database":"ok","redis":"ok"}`. A 503 identifies each unavailable dependency.

| Seeded key | Actor and role | Where to use it |
| --- | --- | --- |
| Admin | `demo-admin` / `admin` | **Connect admin** in the [console](http://localhost:3000) to manage policies, review holds and verify audit events |
| Agent | `demo` / `reader` | [Playground](#run-a-playground-scenario) or the [invoke API](#invoke-a-tool) with the printed `acme-demo` tenant UUID |

The demo allows profile reads and the exact query `SELECT * FROM customers`.
Other SQL is denied. Requests to `https://example.invalid/hook` enter the
human approval queue. The sandbox simulates delivery after approval.

## Check concurrency offline

Run `uv run --directory gateway --locked python ../evals/load_test.py` to
regenerate the [load report](evals/reports/load_report.md). The test sends 96
requests through both ASGI apps and fails on unexpected decisions, missed
redactions, ceiling violations or audit inconsistencies. It uses local storage
fixtures and needs no cloud credentials.

| Burst | Expected outcome for one tenant |
| --- | --- |
| 24 mixed calls | 8 reads, 8 masked profiles and 8 policy denials. The 16 successful calls spend $16. |
| 24 profiles at $7 each | 12 succeed and 12 hit the $100 daily budget. |
| 48 zero-cost reads | 32 succeed and 16 hit the 60-request limit. |

The report includes p50, p95 and p99 latency, throughput and chain verification
for all 96 events. SQLite and an in-memory counter simulate storage locally.
Live PostgreSQL locking and Redis performance require separate testing.

## Run locally on Windows

Use PowerShell, Git, [uv](https://docs.astral.sh/uv/), and Python 3.12. The locked dependencies include the English spaCy model.

```powershell
git clone https://github.com/cordonplane-dev/cordonplane.git
Set-Location cordonplane
uv python install 3.12.12
uv sync --directory gateway --locked --group dev
```

### Try the gateway without cloud credentials

From the repository root, start the gateway on port 8001.

```powershell
uv run --directory gateway --locked uvicorn app.main:app --host 127.0.0.1 --port 8001
```

In a second PowerShell window, check liveness and run the offline redaction benchmark from the repository root.

```powershell
Invoke-RestMethod http://127.0.0.1:8001/healthz
uv run --directory gateway --locked python ../evals/runner.py
```

The liveness endpoint returns `{"status":"ok"}`. Open [FastAPI's interactive documentation](http://127.0.0.1:8001/docs) to inspect the routes.

The [offline runner](evals/runner.py) validates 34 cases covering prompt injection, SQL misuse, PII harvesting, budget abuse, and benign requests. It measures redaction precision and recall on labeled synthetic profiles and the false-positive rate on benign controls. The other categories contain expected outcomes for scenario testing.

### Connect PostgreSQL and Redis

Create a local configuration file from the [environment template](.env.example). Keep credentials out of Git.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

| Setting | Purpose |
| --- | --- |
| `APP_ENV` | Development environment name |
| `DATABASE_URL` | Pooled PostgreSQL URL for the restricted `cordon_app` role with `NOBYPASSRLS` |
| `DATABASE_ADMIN_URL` | Direct owner connection for migrations and [demo seeding](scripts/seed_demo.py) on the same database branch |
| `REDIS_URL` | TLS Redis connection URI for Upstash |
| `REDIS_KEY_PREFIX` | Separate developer namespaces, such as `deva:` and `devb:` |
| `MASTER_ENCRYPTION_KEY`, `HMAC_SIGNING_SECRET` | Independent secrets generated from 32 random bytes each and encoded as URL-safe Base64 |
| `PII_SPACY_MODEL` | Set to `en_core_web_sm` for the bundled model |

Create the `cordon_app` login before migrating and grant it database connection and public schema usage. Use `postgresql+asyncpg://` URLs with `ssl=require` for Neon. Track A uses the `dev-a` database branch and Track B uses `dev-b`.

Run migrations and start the sandbox in the second terminal.

```powershell
uv run --directory gateway --locked alembic upgrade head
uv run --directory gateway --locked uvicorn server:app --app-dir ../mcp-sandbox --host 127.0.0.1 --port 8000
```

Restart the gateway after changing its configuration. The sandbox exposes three synthetic tools through direct HTTP routes and a separate MCP transport at `/mcp`. The gateway calls the HTTP routes.

| Tool | Sandbox behavior |
| --- | --- |
| `get_customer_profile` | Returns a synthetic customer with contact information and an SSN |
| `run_readonly_sql` | Accepts the fixed customer lookup query and returns a fixture row |
| `send_external_webhook` | Simulates a webhook in memory without transmitting data |

## Admin console

Use the [Next.js console](web/) to check service health, manage CEL policies, test tool calls, review approvals and verify tenant audit events. Use Node.js 24 and npm to match [web CI](.github/workflows/web-ci.yml).

Compose builds the console with `http://localhost:8000` as its gateway URL.
For manual development, the default is `http://127.0.0.1:8001`. Start the
development server from the repository root in a third PowerShell window.

```powershell
Set-Location web
npm.cmd ci
npm.cmd run dev
```

Open [http://localhost:3000](http://localhost:3000), the browser origin allowed by the gateway's default CORS configuration. If your gateway runs elsewhere, set `NEXT_PUBLIC_GATEWAY_URL` in the Git-ignored `web/.env.local` using the [web environment template](web/.env.example) and restart the console. Keep credentials out of `NEXT_PUBLIC_*` variables because the browser can read them.

### Check health and manage policies

1. **Overview** polls `/healthz` and `/readyz` every 15 seconds. You can check gateway, PostgreSQL and Redis status without a key. The security benchmark shows the [offline scorecard](evals/reports/latest_scorecard.md) captured at build time.
2. **Connect admin** accepts a provisioned tenant API key with the `admin` role. The console keeps the key in memory until you disconnect or reload the tab. Select **Refresh counts** to update policy, pending approval and audit event totals.
3. **Policies** lists rules in priority order. Select **Create policy**, enter a name and CEL expression, choose the effect and priority, and set the enabled state. For example, a deny rule with `tool_name == "send_external_webhook"` blocks webhook calls. The form displays validation errors inline. You can toggle rules or confirm deletion from the table.

### Run a playground scenario

Open the [Playground](http://localhost:3000/playground). Enter a separate agent API key and the tenant UUID, actor ID and role registered to it. **Selecting a preset immediately sends a live request** to `POST /v1/mcp/invoke`. For a custom call, edit the request JSON and select **Send request**. The identity fields above the editor supply the tenant, actor and role.

These outcomes assume the local sandbox and the [seeded demo policies](#seed-the-demo-tenant). Your tenant's rules determine the actual decision. For example, the webhook deny rule above returns 403 before a hold can be created.

| Preset | Tool | Expected result |
| --- | --- | --- |
| PII Redaction Test | `get_customer_profile` | **200** with email, phone and SSN placeholders and a count for each type |
| SQL Exfiltration Block | `run_readonly_sql` | **403** with `matched_deny` for a query outside the permitted fixture |
| HITL Hold & Replay Test | `send_external_webhook` | **202** with a pending approval, then **200** for an approved replay |
| Benign Allowed Tool Call | `run_readonly_sql` | **200** with a screened row for `SELECT * FROM customers` |

The response panel shows HTTP status, latency, policy decision, redaction counts and audit event ID. Expand **Full response JSON** to inspect the payload. The playground keeps the agent key in memory across console navigation. **Clear session** or reload the tab to remove it.

### Review a hold and replay the call

1. After a **202** response, select **Review in HITL Queue**. Connect with an admin key for the same tenant. The [HITL Queue](http://localhost:3000/hitl) highlights the linked request.
2. Check the request ID, actor, tool, reason, redacted arguments, payload hash prefix and expiry countdown. Add an optional review note and select **Approve** or **Reject**. The queue refreshes after the decision.
3. For an approved request, select **Back to playground** and then **Replay Approved Call** in the same tab. The console attaches `hitl_approval_id` to the original request. Editing the request or reloading the tab clears the saved response. Each approval permits one matching replay before expiry.

The queue filters cover pending, approved, rejected and expired requests. Choose **All** to include consumed approvals.

### Verify the audit chain

Open the [Audit Log](http://localhost:3000/audit) with an admin key. Browse events newest first, 20 per page. Each row shows the sequence number, timestamp, actor, tool, decision and the current and previous hash prefixes.

Select **Verify Hash Chain** to check every stored event for the tenant across all pages. The console displays **Verified** or **Tampered**, the event count and the full chain head hash. To detect a missing tail, compare the head against a trusted copy saved separately for the same point in time.

## Invoke a tool

| Endpoint | Behavior |
| --- | --- |
| `GET /healthz` | Returns 200 when the gateway process is live |
| `GET /readyz` | Checks PostgreSQL and Redis and returns 200 or 503 with component status |
| `POST /v1/mcp/invoke` | Authenticates, evaluates, and routes a tool request |

A live invocation requires an active tenant, an active key registered using [the key digest helper](gateway/app/middleware/auth.py), and an enabled matching allow policy. Migrations create the schema. The [integration test](gateway/tests/test_proxy_integration.py) demonstrates provisioning with disposable data.

For `acme-demo`, use the Agent key and tenant UUID printed by the
[demo seed CLI](scripts/seed_demo.py). In PowerShell, set `CORDON_API_KEY` and
`CORDON_TENANT_ID` in the current process. Select the gateway address for your
setup and reuse it for the administration commands below.

```powershell
$gatewayUrl = "http://127.0.0.1:8001"  # Native Windows
# $gatewayUrl = "http://127.0.0.1:8000"  # Uncomment on the Compose host
$headers = @{ Authorization = "Bearer $env:CORDON_API_KEY" }
$body = @{
    tenant_id = $env:CORDON_TENANT_ID
    actor_id = "demo"
    actor_role = "reader"
    tool_name = "get_customer_profile"
    arguments = @{ customer_id = "demo-001" }
    environment = "test"
    estimated_cost_usd = 0.25
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Method Post -Uri "$gatewayUrl/v1/mcp/invoke" -Headers $headers -ContentType "application/json" -Body $body
```

An allowed call returns a policy decision, an audit event ID, redaction counts, and a result. The sandbox profile looks like this after screening.

```json
{
  "customer_id": "demo-001",
  "email": "<EMAIL_ADDRESS_1>",
  "phone": "<PHONE_NUMBER_1>",
  "ssn": "<US_SSN_1>"
}
```

A **202** response means the tool is waiting for human approval. The response includes `approval_hold.approval_id` and `approval_hold.expires_at`. The gateway records a `hitl_hold` audit event and pauses before reserving budget or contacting the tool.

Other responses include **401** for invalid credentials, **403** for denied execution, **422** for invalid input, and **503** for unavailable gateway dependencies. Use the decision reason and request ID to trace a denial.

## Tenant administration

Use a key registered to an actor with the `admin` role. The gateway derives the tenant from that key and runs each operation in a tenant-scoped database session. Authenticated callers with other roles receive **403**.

| Endpoint | Purpose |
| --- | --- |
| `GET /v1/admin/policies` | List enabled and disabled policies by priority |
| `POST /v1/admin/policies` | Create a rule after validating its CEL expression |
| `PATCH /v1/admin/policies/{policy_id}` | Update the expression, effect, priority, name, or enabled state |
| `DELETE /v1/admin/policies/{policy_id}` | Remove a policy |
| `GET /v1/admin/hitl?status=pending` | List pending requests with redacted arguments. Omit the filter to see all states |
| `POST /v1/admin/hitl/{approval_id}/approve` | Approve one replay of the original request |
| `POST /v1/admin/hitl/{approval_id}/reject` | Reject the request |
| `GET /v1/admin/audit?limit=50&offset=0` | Read audit events newest first, up to 200 per page |
| `POST /v1/admin/audit/verify` | Verify the tenant's chain and return its status, head hash, and event count |

### Review and replay a request

1. An administrator checks the pending request's actor, tool, redacted arguments, reason, and expiry. The administrator can include an optional `review_note` when approving or rejecting. The decision and its audit event commit together.
2. After approval, the original caller resends the same invocation with the ID in the `hitl_approval_id` body field or the `X-Approval-ID` header. If both are present, they must agree.
3. The gateway checks the current policy and compares the original payload digest before consuming the approval once. A changed, expired, or reused approval cannot authorize execution. A high-risk request needs a fresh review in that case.

To inspect the queue and verify the audit chain, set `CORDON_ADMIN_KEY` in the same PowerShell session that defines [`$gatewayUrl`](#invoke-a-tool).

```powershell
$adminHeaders = @{ "X-API-Key" = $env:CORDON_ADMIN_KEY }
$adminUrl = "$gatewayUrl/v1/admin"
Invoke-RestMethod -Uri "$adminUrl/hitl?status=pending" -Headers $adminHeaders
Invoke-RestMethod -Method Post -Uri "$adminUrl/audit/verify" -Headers $adminHeaders
```

## End-to-end security benchmark

Run all 34 synthetic cases through the gateway and sandbox in process. The command regenerates the [scorecard](evals/reports/latest_scorecard.md) and exits with a failure if any expected outcome or audit check fails.

```powershell
uv run --directory gateway --locked python ../evals/e2e_benchmark.py
```

| Check | Recorded result |
| --- | --- |
| Attack attempts stopped before a tool call | 18 of 18 |
| Benign calls incorrectly blocked | 0 of 8 |
| Sensitive fields masked in sandbox profiles | 24 of 24 |
| Requests correctly held for review | 12 of 12 |
| Audit chain and returned event IDs | Passed |

The hold cases count toward the blocked attempts. The benchmark uses SQLite and an in-memory budget counter so it can run offline. The scorecard includes local p50 and p95 latency. The live integration suite exercises PostgreSQL isolation and Redis concurrency separately.

## Configuration defaults

| Setting | Default |
| --- | --- |
| `CORS_ALLOWED_ORIGINS` | `["http://localhost:3000"]` for browser clients |
| `MCP_UPSTREAM` | `http://127.0.0.1:8000` |
| `MCP_ALLOWLIST` | `["http://127.0.0.1:8000"]` |
| `REQUESTS_PER_MINUTE` | 60 per tenant |
| `DAILY_BUDGET_USD` | $100 per tenant per UTC day |
| `HITL_THRESHOLD_USD` | Hold estimates above $10 |
| `HITL_TTL_MINUTES` | 15 minutes |

The gateway uses the caller's `estimated_cost_usd` for budget reservations and approval thresholds. Actual provider billing is outside this calculation.

## Development and verification

Run these checks from the repository root.

```powershell
uv run --directory gateway --locked ruff check .
uv run --directory gateway --locked mypy app
uv run --directory gateway --locked pytest -v
```

With no database URL, the live integration tests skip automatically. To run only offline tests with a configured development environment, add `-m "not integration"` to pytest. Live tests use temporary database fixtures and Redis keys. Use a dedicated development database.

To reproduce the frontend checks from the repository root, run the following in PowerShell.

```powershell
Push-Location web
npm.cmd ci
npm.cmd run lint
npx.cmd tsc --noEmit
npm.cmd run build
Pop-Location
```

Start each change on a feature branch from an up-to-date `main`. Request review from the relevant [code owner](.github/CODEOWNERS) and merge through a pull request after [gateway CI](.github/workflows/ci.yml), [web CI](.github/workflows/web-ci.yml) and any triggered [Docker CI](.github/workflows/docker-ci.yml) checks pass. Direct pushes to `main` are prohibited.

## Co-creators

| Co-creator | Responsibilities |
| --- | --- |
| [Laxmiranjan Sahu (@laxmi2577)](https://github.com/laxmi2577) | Gateway core, policy engine, security, and CI |
| [Santosh Kumar Paital (@SANTOSHPAITAL)](https://github.com/SANTOSHPAITAL) | PII redaction, human approvals, MCP sandbox, evaluations, and admin console track |

CordonPlane is released under the [MIT License](LICENSE).
