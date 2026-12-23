# CordonPlane threat model

This model covers the [gateway contract](contracts/gateway-v1.yaml), the three [sandbox tools](../mcp-sandbox/server.py) and the [console](../web/src/app/console.tsx). Protect tenant records, review decisions, spending capacity, API credentials and evidence of tool use. Assume an agent can be misled by hostile content and a legitimate caller can submit arbitrary arguments.

## Trust boundaries

| Crossing | Trust decision |
| --- | --- |
| Agent or browser to FastAPI | Treat request fields as claims. [Middleware](../gateway/app/middleware/context.py) authenticates protected routes. [Auth](../gateway/app/middleware/auth.py) accepts one bearer or `X-API-Key` credential. The [admin router](../gateway/app/admin/router.py) enforces route-specific privileges for API keys and verified OIDC identities. |
| Gateway to PostgreSQL | The normal process uses `cordon_app`. The [migration runner](../gateway/alembic/env.py) and [seed CLI](../scripts/seed_demo.py) require a separate privileged connection. Operators controlling that connection are trusted. |
| Gateway to Redis | Every worker enforcing a tenant's limits must share the same Redis namespace. A prefix separates keys, but a principal with broad Redis write permission can reset counters. |
| Gateway to tool | Only configured tools and origins are eligible. Treat returned JSON as sensitive. The demo calls HTTP endpoints under `/tools/`. The sandbox also exposes a separate MCP transport. |
| Reviewer to browser | Administrators can change policies and review holds. Protect their keys and browser sessions separately from agent workloads. The application does not require a second distinct person to review a call. |
| Gateway to model provider | The tenant authorizes an external processor. The gateway decrypts its provider key and sends supported request fields over HTTPS. Treat model output as untrusted. |
| Gateway to external storage, SIEM and telemetry | Operators control storage and collector settings. Tenant admins control webhook destinations. Each destination has its own access, retention and incident response requirements. |

## What can go wrong

### An identity or automation receives excessive access

The [OIDC verifier](../gateway/app/auth/oidc.py) uses the tenant and issuer hints to locate an active [RLS-protected configuration](../gateway/alembic/versions/0007_oidc.py). It verifies RS256 or ES256 signatures with cached JWKS, issuer, audience, signed tenant, subject and time claims. Treat tenant and group assignment as issuer-controlled. The highest mapped role wins. Unmapped identities receive 403. Viewers have read access except OIDC configuration, operators can also review holds and admins manage configuration. This is pasted-token SSO without an interactive browser redirect or automatic renewal.

For [GitOps](GITOPS.md), validate untrusted changes without write credentials. Restrict apply to protected deployments. Explicit pruning can delete unrelated deny rules across the tenant. Review the complete inventory and serialize writers.

### A caller substitutes another tenant's UUID

The [router](../gateway/app/proxy/router.py) compares the submitted tenant, actor and role to the authenticated principal. A mismatch denies execution. The [database helper](../gateway/app/core/db.py) sets `app.current_tenant_id` locally within each transaction.

[Migration 0001](../gateway/alembic/versions/0001_initial_rls_and_audit.py) enables and forces RLS on policies and audit events. [0003](../gateway/alembic/versions/0003_hitl_approvals.py) does the same for holds. [0002](../gateway/alembic/versions/0002_tenant_api_keys.py) scopes active-key lookup to `app.auth_digest` before a tenant is known. Forced RLS also covers [provider envelopes](../gateway/alembic/versions/0004_provider_vault.py), [anchor receipts](../gateway/alembic/versions/0005_audit_chain_anchors.py) and [SIEM sinks](../gateway/alembic/versions/0006_siem_sinks.py). The tenants directory itself has no such policy.

[PostgreSQL RLS](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) requires a restricted runtime role. Superusers and bypass roles can evade these policies. A stolen application database login can set session variables itself. Restrict direct database access and keep the owner URL away from untrusted workloads.

### A prompt asks the agent to export a customer or execute arbitrary SQL

[Presidio and custom detectors](../gateway/app/pii/redactor.py) screen arguments and results. [CEL evaluation](../gateway/app/policy/engine.py) runs on screened arguments, denies on evaluation failure or no match, and prioritizes a matching deny over any allow. The demo reader is limited to a fixed customer query, profile reads and the demo webhook URL. The sandbox returns fixtures without executing SQL or transmitting a webhook.

The gateway cannot infer the user's intent. Novel identifiers may evade detection. Masking can change argument semantics. Free-form review notes, identities and other metadata should never contain secrets. Validate tool-specific authorization and customer ownership at the service that owns the data.

### A model request exposes data or misuses a provider key

The [vault](../gateway/app/llm/vault.py) encrypts provider credentials and SIEM signing secrets with a fresh random 256-bit data encryption key (DEK) and AES-GCM nonce per write. The [key provider](../gateway/app/core/keys.py) wraps only the DEK using a separate key encryption key (KEK). Local wrapping uses AES-256-GCM. AWS KMS receives the DEK over signed HTTPS and binds its encryption context to the tenant UUID, resource type, provider name or sink UUID, and format. These identifiers are public metadata. The payload uses the same fields as authenticated data. KMS credentials and custom endpoints are privileged configuration. An untrusted endpoint could read DEKs.

[Migration 0008](../gateway/alembic/versions/0008_vault_keys.py) keeps RLS and separates wrapped keys, KEK IDs and versions from encrypted payloads. NULL metadata selects the legacy local envelope. The admin API exposes only public metadata and the last four secret characters. A compromised gateway can still decrypt secrets. KMS availability and permissions are required for KMS-backed reads. During [rotation](RUNBOOK.md#rotate-secrets), deploy overlapping read keys before switching writers. Retire old keys only after verification and preserve access for backup recovery.

The [LLM routes](../gateway/app/llm/router.py) derive identity from the gateway key, apply [input screening](../gateway/app/llm/request.py), evaluate tenant policies and reserve budget before forwarding. Scope rules by action, provider, model and role. Broad tool policies can also match model traffic. Model calls have no HITL gate. The [transport](../gateway/app/llm/upstream.py) pins a checked public address for a fixed provider origin and disables redirects and environment proxies.

Redaction covers selected inbound text and tool fields. Extra request fields and responses, including SSE, can contain sensitive content. Restrict allowed clients and provider retention. Streaming errors can arrive after HTTP 200. Signed usage metadata records counts and internal costs. [Settlement](../gateway/app/llm/billing.py) can use estimates when usage is missing, and pricing is independent of provider invoices.

### A caller changes an approved payload or submits two replays

The [HITL gate](../gateway/app/hitl/service.py) holds permitted MCP webhook calls and tool estimates strictly above the threshold. It stores redacted arguments for review and hashes the original validated context before masking. The canonical JSON covers tenant, actor, role, tool, arguments, environment and estimate. The approval ID is excluded. SHA-256 binds the request without providing encryption.

The caller must pass policy again. A [row lock](../gateway/app/hitl/repository.py) protects expiry, review and one-time consumption. A stale or changed approval cannot authorize execution. A high-risk call can receive a fresh hold. Consumption precedes budget reservation, so a subsequent failure can require another review. Review actions and their audit events share a transaction. Tool execution and audit append do not.

### A burst races the budget or understates cost

[Lua reservation](../gateway/app/budget/enforcer.py) uses Redis time for fixed minute and UTC-day windows, checks both limits, then records a request and integer microdollars in one operation. Redis errors during reservation deny forwarding. The router refunds estimated spend for connection failures or upstream 422 responses, retaining the request count. A read timeout leaves execution uncertain.

For MCP calls the caller supplies the estimate. Zero-cost calls still consume rate capacity. Denials and holds before reservation consume neither. These controls cannot enforce actual provider billing or cap unauthenticated traffic, policy evaluation or redaction work.

### A tool attempts server-side request forgery

The [proxy client](../gateway/app/proxy/client.py) builds paths from three fixed names, checks exact origin membership and rejects credentials, non-root paths, query strings and fragments. HTTPX disables redirects and environment proxies. This controls the gateway's immediate destination. It cannot constrain a real downstream tool's own network calls. Operators must control DNS, egress and which origins may be configured.

### Someone edits, deletes or restores audit rows

The runtime role receives SELECT and INSERT on audit events. A trigger rejects updates and deletes. The [writer](../gateway/app/audit/writer.py) takes a tenant-derived transaction advisory lock, then reads the head in a separate statement under READ COMMITTED. The unique tenant/sequence pair backs up sequencing. [Transaction locks](https://www.postgresql.org/docs/current/explicit-locking.html) end with the transaction and work with [Neon transaction pooling](https://neon.com/docs/connect/connection-pooling).

The [verifier](../gateway/app/audit/hash_chain.py) recomputes HMAC-SHA256 over each canonical event except its own hash, including the payload digest and predecessor. Removing an interior row leaves a gap. **Removing the newest row leaves a valid prefix.** No later row references the missing event. With `AUDIT_ANCHOR_BACKEND=none` (the default), the API checks only the retained chain and accepts an empty history with a zero genesis head. Tail truncation remains undetectable in this mode.

### External head checkpoints

A tenant admin or the [scheduled job](../scripts/anchor_audit_heads.py) can publish a signed checkpoint after validating the chain. The [sink](../gateway/app/audit/anchors.py) signs canonical JSON containing the tenant UUID, sequence, head hash and UTC timestamp with HMAC-SHA256 using the signing secret. Objects contain no event payloads. The [receipt migration](../gateway/alembic/versions/0005_audit_chain_anchors.py) forces RLS and grants the runtime role SELECT and INSERT only. Receipts are operational metadata.

[Verification](../gateway/app/audit/checkpoints.py) discovers the latest checkpoint directly in external storage even if someone deletes the database receipts. It validates the signature, tenant and sequence-derived name before comparing the event hash at that sequence. Older verified checkpoints remain valid as new events arrive. A database rollback below the signed sequence raises `tail_truncated`. A changed digest or invalid signature raises `mismatch`. Loss **after** the latest checkpoint remains undetectable until independently observed.

Protect the store independently of PostgreSQL. Local files are useful for offline tests but an attacker controlling the machine can remove them. Use off-database storage with independent retention controls for meaningful rollback resistance. Deny deletion, replacement, delete markers and retention bypass. WORM protects retained versions, but an unauthorized new version or delete marker can hide a valid object from normal reads. Monitor writes and version history separately. An attacker controlling both histories can replay an older valid pair. A stolen signing key can enable forgery. Preserve matching key versions during recovery.

The [S3 adapter](../gateway/app/audit/s3.py) requires a public HTTPS endpoint, pins the checked address and disables redirects and environment proxies. Keep endpoint configuration trusted and restrict egress. See [setup](RUNBOOK.md#publish-audit-checkpoints) and [incident response](RUNBOOK.md#respond-to-a-verification-alert).

## SIEM delivery and export

The [SIEM API](../gateway/app/admin/siem.py) derives the tenant from the authenticated principal. The shared envelope helper binds each signing secret to the tenant and sink UUID in a separate SIEM context. Only the suffix is returned. Names and destination URLs remain visible to administrators. Treat a compromised administrator as able to redirect future audit metadata.

[Dispatch](../gateway/app/audit/siem.py) requires HTTPS and rejects credentials, queries and fragments. The [shared transport](../gateway/app/core/public_http.py) checks DNS answers for non-public addresses and blocked metadata destinations, pins the validated address while preserving TLS hostname verification and does not follow redirects. Rechecking on delivery limits DNS rebinding. A public endpoint can still forward data elsewhere. Enforce organization-specific egress policy outside the gateway.

Receivers must verify the timestamp and HMAC-SHA256 signature over the exact bytes, reject stale requests and deduplicate IDs. The signature alone cannot prevent replay. Delivery begins after commit, outside the audit lock. Each process runs two workers with a 512-job in-memory queue. Overload, restarts or exhausted retries can lose notifications. Ordering and exactly-once delivery are not guaranteed. The [runbook](RUNBOOK.md#operate-siem-webhooks) explains recovery.

The NDJSON export and automatic webhook body use the same selected fields. They omit raw actor names, tool names, usage and payloads. Tenant IDs, timestamps, decisions and hashes still reveal activity. Restrict downloads and downstream access. A partial export cannot independently verify the complete audit chain.

## Logs, tracing and metrics

[Request logging](../gateway/app/core/logging.py) uses route templates and a credential filter. Never rely on pattern matching to scrub arbitrary data from custom logs. Tenant IDs and caller-supplied correlation IDs can be sensitive. The [optional OTLP exporter](../gateway/app/core/telemetry.py) records stage spans without raw prompts, keys or exception details. Treat collector configuration as trusted.

[Metrics](../gateway/app/core/metrics.py) omit actor, tenant and request IDs. Aggregate volumes and outcomes can still reveal activity. The [metrics route](../gateway/app/main.py) requires a separate bearer credential when configured. An empty token disables access in production but leaves other environments public. Explicitly set production mode and restrict network access.

## Changes to code and dependencies

[Security CI](../.github/workflows/security-ci.yml) runs on pull requests and pushes to main. Gitleaks uses full checkout history with a checksum-verified CLI fallback when the organization action license is unavailable. Bandit checks medium and high severity findings. pip-audit checks locked runtime versions against OSV. npm audit checks production dependencies at the high threshold. [Gateway tests](../gateway/tests/test_contract_and_auth_guards.py) compare route methods to the contract and check unauthenticated rejection.

These checks can miss undisclosed vulnerabilities, novel secret formats and authorization mistakes between authenticated users. They do not revoke exposed credentials. Investigate alerts, restrict access, rotate affected secrets using the [rotation procedure](RUNBOOK.md#rotate-secrets) and review historical exposure.

## Browser credentials

The [admin client](../web/src/lib/api.ts) captures the admin key or OIDC token in a closure held in React state. The [playground session](../web/src/app/playground/session.tsx) holds the Agent key separately across client navigation for replay. Neither is written by the console to browser storage, cookies or public environment settings. This avoids leaving a reusable key after reload. Disconnect the admin, clear the playground session and close the tab on shared machines. Reloading does not revoke a key. Active XSS, browser extensions, debugging tools or a compromised workstation can still expose it.

## Deployment boundaries

[Compose](../docker-compose.yml) binds host ports to loopback. The sandbox exposes raw synthetic fields and bypasses the gateway when called directly. Keep it private. CORS limits browser origins and cannot authenticate a non-browser caller. The [deployment blueprints](DEPLOYMENT.md) include a Caddy TLS configuration and a private sandbox layout. Operators own firewall rules, DNS, private routing, egress restrictions, DDoS protection, the SIEM receiver and checkpoint scheduling. The [Terraform blueprint](../infra/terraform/README.md) requires IMDSv2 and encrypted root storage, with SSH restricted to the operator CIDR. Egress remains open. Protect state, host access and the private gateway file. The profile cannot automatically sign gateway KMS requests. Before exposing a service, assign owners for those controls, secret storage, backup recovery and alerting. [Docker CI](../.github/workflows/docker-ci.yml) checks startup with placeholders and cannot establish cloud isolation.
