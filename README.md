# CordonPlane

A tool that accepts a customer ID cannot tell whether an agent is working for the right tenant. A valid tool call can still disclose personal data, trigger an unwanted webhook or exhaust a shared budget.

**CordonPlane makes a decision before the tool runs.** A support agent can read a masked customer profile. Sending the demo webhook requires human approval. A tenant administrator can inspect both decisions and verify the audit history.

[Quickstart](#native-quickstart) · [Console demo](#try-the-four-playground-scenarios) · [Threat model](docs/SECURITY.md) · [Runbook](docs/RUNBOOK.md) · [OpenAPI](docs/contracts/gateway-v1.yaml) · [Benchmarks](#measured-results)

## How one invocation works

```mermaid
flowchart TD
    A["Agent request · POST /v1/mcp/invoke"] --> B["HMAC API key authentication and identity check"]
    B --> C["Presidio PII and secret redaction"]
    C --> D["CEL evaluation with PostgreSQL RLS-scoped policies"]
    D -->|Allow| E["Check tool and upstream allowlist"]
    E --> F["HITL approval gate · SHA-256-bound replay"]
    F -->|Cleared| G["Atomic Redis Lua rate and budget reservation"]
    G -->|Reserved| H["Allowlisted MCP proxy · HTTP tool route"]
    H --> I["Redact tool result"]
    I --> J["Hash-chained tenant audit log"]
    D -->|Deny| J
    E -->|Disallowed destination| J
    F -->|Hold| J
    G -->|Limit reached| J
    H -->|Upstream error| J
    J -->|Admin API| K["Next.js security console"]
    K -->|Approve or reject| L["Record review and update hold"]
    L --> J
    K -.->|Agent replays approved call| A
```

The [router](gateway/app/proxy/router.py) validates the destination before placing a hold. Approval records a decision. The caller must replay the request to execute it. Authentication and validation can stop requests before an invocation event exists.

## Security invariants

| Property | Mechanism and source |
| --- | --- |
| Identity comes from the key | [Authentication](gateway/app/middleware/auth.py) resolves an active HMAC-SHA256 digest. The router checks tenant, actor and role. |
| Tenant data stays scoped | PostgreSQL migrations enable and force RLS for [policies and events](gateway/alembic/versions/0001_initial_rls_and_audit.py), [active-key lookup](gateway/alembic/versions/0002_tenant_api_keys.py) and [holds](gateway/alembic/versions/0003_hitl_approvals.py). [Tenant sessions](gateway/app/core/db.py) set transaction-local context. Provision `cordon_app` with `NOBYPASSRLS`. |
| Deny overrides allow | [CEL](gateway/app/policy/engine.py) fails closed on errors or no match. [Redaction](gateway/app/pii/redactor.py) screens arguments before evaluation and results before return. |
| Replay binds one invocation | [HITL](gateway/app/hitl/service.py) compares SHA-256 over the canonical original context. [Row locks](gateway/app/hitl/repository.py) serialize approval consumption. |
| Limits hold across workers | [Redis Lua](gateway/app/budget/enforcer.py) checks both limits and reserves requests and estimated spend atomically. |
| Proxy destination is constrained | [HTTP client](gateway/app/proxy/client.py) requires a known tool and exact allowed origin, rejects embedded credentials and disables redirects to limit SSRF. |
| Writers serialize per tenant | [Audit writer](gateway/app/audit/writer.py) takes `pg_advisory_xact_lock` before reading the head. Lock and append share one transaction, compatible with Neon PgBouncer transaction pooling. |
| Retained history is verifiable | [Chain verifier](gateway/app/audit/hash_chain.py) checks tenant, sequence, previous hash and HMAC-SHA256. Tail loss needs an independent checkpoint. |
| Browser keys are transient | [Console](web/src/app/console.tsx) and [Playground](web/src/app/playground/session.tsx) keep separate credentials in React memory. Reloading clears them. |

## Measured results

**End-to-end red team.** [34 of 34 cases](evals/reports/latest_scorecard.md) matched expectations. Blocks include denials and pending holds with zero downstream calls. Recall covers email, phone and SSN in eight synthetic profiles.

| Metric | Result |
| --- | --- |
| Attack block rate | 100.00% (18/18) |
| False positive rate on benign calls | 0.00% (0/8) |
| PII redaction recall | 100.00% (24/24) |
| HITL hold accuracy | 100.00% (12/12) |
| Audit chain verification | PASS |
| Gateway latency p50 | 71.78 ms |
| Gateway latency p95 | 622.15 ms |

**Single-tenant load.** [Three bursts](evals/reports/load_report.md) sent 24, 24 and 48 requests. The $100 budget and 60-request ceiling held. All 96 audit sequences were contiguous and unique, the chain verified and no 5xx or transport failures occurred.

| Calls | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
| ---: | ---: | ---: | ---: | ---: |
| 96 | 2752.33 | 8450.61 | 8477.47 | 5.97 |

Both runs used in-process HTTPX ASGI transport, SQLite and an in-memory budget counter. Sequential timings include model startup. Load timings exclude warmup. Live network latency, PostgreSQL contention and Redis performance require separate measurement.

## Native quickstart

Use Windows PowerShell, macOS or Linux with Git, uv, Python 3.12, Node.js 24, npm and curl. No local container runtime is required. Start in the repository root. On Windows use `npm.cmd` if PowerShell blocks the npm script.

**1. Prepare dependencies and copy the template.** Existing local settings are preserved.

```sh
uv sync --directory gateway --locked --group dev
npm --prefix web ci
uv run --directory gateway --locked python -c "from pathlib import Path; p=Path('../.env'); p.exists() or p.write_bytes(Path('../.env.example').read_bytes())"
```

**2. Configure the development branch.** Follow [database and Redis setup](docs/RUNBOOK.md#provision-a-development-branch). Put the pooled restricted URL and direct owner URL for the same Neon branch in `.env`. Add the Upstash TLS URI, isolated prefix and two independent secrets. Confirm `APP_ENV=development`.

**3. Migrate and seed** in a private terminal. Save the tenant UUID and newly issued keys securely. [Rerunning the seed](scripts/seed_demo.py) cannot recover existing keys.

```sh
uv run --directory gateway --locked alembic upgrade head
uv run --directory gateway python ../scripts/seed_demo.py
```

**4. Start each service** in a separate terminal from the root.

```sh
uv run --directory gateway --locked uvicorn server:app --app-dir ../mcp-sandbox --host 127.0.0.1 --port 8000
uv run --directory gateway --locked uvicorn app.main:app --host 127.0.0.1 --port 8001
npm --prefix web run dev
```

Check [readiness](http://127.0.0.1:8001/readyz) for `{"database":"ok","redis":"ok"}`. If either dependency is unavailable, follow the [startup checks](docs/RUNBOOK.md#configure-and-start-natively) before sending credentials.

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

Expect masked profile fields, `pii_redaction` counts and an `audit_event_id`. Check the verification body's `status`, `event_count` and `chain_head_hash`. Follow the [incident procedure](docs/RUNBOOK.md#respond-to-a-verification-alert) if verification fails.

## Optional containers and cloud deployment

[Compose](docker-compose.yml) publishes the gateway on **8000**, sandbox on **8001** and console on **3000**, all on loopback. The API ports are reversed from native development. Send keys only to the gateway. Compose uses external Neon and Upstash and waits for sandbox health, then gateway liveness.

[Docker CI](.github/workflows/docker-ci.yml) builds the [gateway](gateway/Dockerfile), [sandbox](mcp-sandbox/Dockerfile) and [standalone web](web/Dockerfile) images on Ubuntu for matching pull requests and main pushes. It checks non-root users and startup with placeholders. Cloud readiness and deployment require separate [operator controls](docs/SECURITY.md#deployment-boundaries).

## Provider vault and HTTP LLM proxy

Apply the gateway migration before starting the updated app. Keep `MASTER_ENCRYPTION_KEY` stable and backed up securely. It must decode from URL-safe Base64 to 32 bytes. Each rotation generates a fresh AES-256-GCM data key. Both the data key and the provider credential are authenticated against the tenant and provider. Changing the master key without rewrapping existing data keys makes them unreadable.

1. With a tenant **admin** gateway credential, send `POST /v1/admin/providers` with `provider` (`openai` or `anthropic`), a write-only `api_key` and an optional non-secret `key_label`. There is one credential per provider per tenant. Repeating POST rotates it and preserves disabled status. Only the matching HTTPS origin at `api.openai.com` or `api.anthropic.com` is accepted.
2. Use `GET /v1/admin/providers` to find its ID and final four characters. Use `PATCH /v1/admin/providers/{id}` with `is_active` or a replacement `api_key`, or DELETE that path to remove the credential. Use a trusted TLS connection outside loopback. Keep provider credentials out of the console, logs and shell history.
3. Review existing CEL rules before enabling credentials. Broad allows also apply to LLM calls. A narrow example is `action_type == "llm_invoke" && actor_role == "reader" && provider == "openai" && model == "gpt-4o-mini" && estimated_tokens <= 8192`. Rules can also inspect `stream`, `redaction_counts` and redacted `arguments`. MCP calls have `action_type == "mcp_invoke"`. Deny takes precedence and no match denies.
4. Send the **agent gateway key** as `Authorization: Bearer <gateway-key>` or `X-API-Key` to the gateway. Use `POST /v1/chat/completions` for OpenAI or `POST /v1/messages` for Anthropic. The gateway supplies provider authentication and the Anthropic version. Real requests can incur provider charges.

Both paths support JSON and incremental SSE with `stream: true`. This example shows the common text request shape.

```json
{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Summarize the meeting."}],"max_tokens":128,"stream":false}
```

Use an Anthropic model and an explicit `max_tokens` on the messages path. OpenAI also accepts `max_completion_tokens` instead of `max_tokens`. The server caps a single completion at `LLM_MAX_TOKENS` (default 4096). The proxy screens inbound text, text parts and tool arguments with Presidio. It relays provider output without outbound PII filtering. Media blocks are unsupported.

### Budget and audit

The gateway reserves against the shared tenant Redis rate and USD limits using serialized input bytes plus framing overhead and the output cap. These are internal estimates in USD per million tokens, independent of provider invoices.

| Model | Input | Output |
| --- | ---: | ---: |
| `gpt-4o-mini` | 0.15 | 0.60 |
| `gpt-4o` | 2.50 | 10 |
| `claude-3-5-sonnet-20241022` | 3 | 15 |
| Other models | 100 | 500 |

Reported usage settles the reservation in microdollars. A rejected upstream request releases the USD hold. A completed response missing usage retains the estimate for missing counts. Interrupted streams use a bounded estimate when final usage is unavailable. Request counts are never refunded. The signed `llm_usage` field on tenant audit events records counts, estimated status, latency, cost and decision without prompts or provider secrets.

Run `uv run --directory gateway --locked pytest -q tests/test_llm.py -m "not integration"` to exercise the proxy with synthetic credentials and mocked providers. The integration test uses a disposable PostgreSQL schema when configured.

## Current Scope & Next Milestones

**Shipped in this repository** — Encrypted tenant provider vault, OpenAI and Anthropic HTTP proxy, MCP tool policy gateway for three HTTP tool routes, PII and secret redaction, human approval and replay, Redis reservations, hash-chained tenant audit events and a Next.js console for policies, reviews, verification and testing.

**Planned** — External audit head anchoring, managed cloud deployment, SSO and SIEM integration.

See the [runbook](docs/RUNBOOK.md#native-verification) for checks and benchmarks. Submit changes through a feature branch and the [PR template](.github/pull_request_template.md).

## Co-creators

| Co-creator | Responsibilities |
| --- | --- |
| [Laxmiranjan Sahu (@laxmi2577)](https://github.com/laxmi2577) | Gateway core, policy engine, security, and CI |
| [Santosh Kumar Paital (@SANTOSHPAITAL)](https://github.com/SANTOSHPAITAL) | PII redaction, human approvals, MCP sandbox, evaluations, and admin console track |

CordonPlane is released under the [MIT License](LICENSE).
