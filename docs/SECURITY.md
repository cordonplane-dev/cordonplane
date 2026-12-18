# CordonPlane threat model

This model covers the [gateway contract](contracts/gateway-v1.yaml), the three [sandbox tools](../mcp-sandbox/server.py) and the [console](../web/src/app/console.tsx). Protect tenant records, review decisions, spending capacity, API credentials and evidence of tool use. Assume an agent can be misled by hostile content and a legitimate caller can submit arbitrary arguments.

## Trust boundaries

| Crossing | Trust decision |
| --- | --- |
| Agent or browser to FastAPI | Treat request fields as claims. [Middleware](../gateway/app/middleware/context.py) authenticates protected routes. [Auth](../gateway/app/middleware/auth.py) accepts one bearer or `X-API-Key` credential. The [admin router](../gateway/app/admin/router.py) checks the admin role and derives tenant scope from the key. |
| Gateway to PostgreSQL | The normal process uses `cordon_app`. The [migration runner](../gateway/alembic/env.py) and [seed CLI](../scripts/seed_demo.py) require a separate privileged connection. Operators controlling that connection are trusted. |
| Gateway to Redis | Every worker enforcing a tenant's limits must share the same Redis namespace. A prefix separates keys, but a principal with broad Redis write permission can reset counters. |
| Gateway to tool | Only configured tools and origins are eligible. Treat returned JSON as sensitive. The demo calls HTTP endpoints under `/tools/`. The sandbox also exposes a separate MCP transport. |
| Reviewer to browser | Administrators can change policies and review holds. Protect their keys and browser sessions separately from agent workloads. The application does not require a second distinct person to review a call. |

## What can go wrong

### A caller substitutes another tenant's UUID

The [router](../gateway/app/proxy/router.py) compares the submitted tenant, actor and role to the authenticated principal. A mismatch denies execution. The [database helper](../gateway/app/core/db.py) sets `app.current_tenant_id` locally within each transaction.

[Migration 0001](../gateway/alembic/versions/0001_initial_rls_and_audit.py) enables and forces RLS on policies and audit events. [0003](../gateway/alembic/versions/0003_hitl_approvals.py) does the same for holds. [0002](../gateway/alembic/versions/0002_tenant_api_keys.py) scopes active-key lookup to `app.auth_digest` before a tenant is known. The tenants directory itself has no such policy.

[PostgreSQL RLS](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) requires a restricted runtime role. Superusers and bypass roles can evade these policies. A stolen application database login can set session variables itself. Restrict direct database access and keep the owner URL away from untrusted workloads.

### A prompt asks the agent to export a customer or execute arbitrary SQL

[Presidio and custom detectors](../gateway/app/pii/redactor.py) screen arguments and results. [CEL evaluation](../gateway/app/policy/engine.py) runs on screened arguments, denies on evaluation failure or no match, and prioritizes a matching deny over any allow. The demo reader is limited to a fixed customer query, profile reads and the demo webhook URL. The sandbox returns fixtures without executing SQL or transmitting a webhook.

The gateway cannot infer the user's intent. Novel identifiers may evade detection. Masking can change argument semantics. Free-form review notes, identities and other metadata should never contain secrets. Validate tool-specific authorization and customer ownership at the service that owns the data.

### A caller changes an approved payload or submits two replays

The [HITL gate](../gateway/app/hitl/service.py) holds permitted external webhooks and estimates strictly above the threshold. It stores redacted arguments for review and hashes the original validated context before masking. The canonical JSON covers tenant, actor, role, tool, arguments, environment and estimate. The approval ID is excluded. SHA-256 binds the request without providing encryption.

The caller must pass policy again. A [row lock](../gateway/app/hitl/repository.py) protects expiry, review and one-time consumption. A stale or changed approval cannot authorize execution. A high-risk call can receive a fresh hold. Consumption precedes budget reservation, so a subsequent failure can require another review. Review actions and their audit events share a transaction. Tool execution and audit append do not.

### A burst races the budget or understates cost

[Lua reservation](../gateway/app/budget/enforcer.py) uses Redis time for fixed minute and UTC-day windows, checks both limits, then records a request and integer microdollars in one operation. Redis errors during reservation deny forwarding. The router refunds estimated spend for connection failures or upstream 422 responses, retaining the request count. A read timeout leaves execution uncertain.

The caller supplies the estimate. Zero-cost calls still consume rate capacity. Denials and holds before reservation consume neither. These controls cannot enforce actual provider billing or cap unauthenticated traffic, policy evaluation or redaction work.

### A tool attempts server-side request forgery

The [proxy client](../gateway/app/proxy/client.py) builds paths from three fixed names, checks exact origin membership and rejects credentials, non-root paths, query strings and fragments. HTTPX disables redirects and environment proxies. This controls the gateway's immediate destination. It cannot constrain a real downstream tool's own network calls. Operators must control DNS, egress and which origins may be configured.

### Someone edits, deletes or restores audit rows

The runtime role receives SELECT and INSERT on audit events. A trigger rejects updates and deletes. The [writer](../gateway/app/audit/writer.py) takes a tenant-derived transaction advisory lock, then reads the head in a separate statement under READ COMMITTED. The unique tenant/sequence pair backs up sequencing. [Transaction locks](https://www.postgresql.org/docs/current/explicit-locking.html) end with the transaction and work with [Neon transaction pooling](https://neon.com/docs/connect/connection-pooling).

The [verifier](../gateway/app/audit/hash_chain.py) recomputes HMAC-SHA256 over each canonical event except its own hash, including the payload digest and predecessor. Removing an interior row leaves a gap. **Removing the newest row leaves a valid prefix.** No later row references the missing event. The API verifies what PostgreSQL returns and accepts an empty history with a zero genesis head.

The library accepts `expected_head`. The admin endpoint supplies no external checkpoint. Independently retain a trusted tenant ID, sequence, hash and time to detect rollback through that sequence. Compare the matching historical row when newer events exist. Anything after the last checkpoint remains exposed. A compromised signing secret plus database write access can enable forged history. Follow the [incident procedure](RUNBOOK.md#respond-to-a-verification-alert).

## Browser credentials

The [admin client](../web/src/lib/api.ts) captures its key in a closure held in React state. The [playground session](../web/src/app/playground/session.tsx) holds the Agent key separately across client navigation for replay. Neither is written by the console to browser storage, cookies or public environment settings. This avoids leaving a reusable key after reload. Disconnect the admin, clear the playground session and close the tab on shared machines. Reloading does not revoke a key. Active XSS, browser extensions, debugging tools or a compromised workstation can still expose it.

## Deployment boundaries

[Compose](../docker-compose.yml) binds host ports to loopback. The sandbox exposes raw synthetic fields and bypasses the gateway when called directly. Keep it private. CORS limits browser origins and cannot authenticate a non-browser caller. The repository provides no managed ingress TLS, cloud firewall, private routing, outbound network policy, DDoS protection, SSO, SIEM or automatic external head anchoring. Before exposing a service, assign owners for those controls, secret storage, backup recovery and alerting. [Docker CI](../.github/workflows/docker-ci.yml) checks startup with placeholders and cannot establish cloud isolation.
