# CordonPlane operations runbook

Use this guide for an isolated development environment. Work from the repository root. Keep connection strings, keys, customer data and full terminal transcripts out of Git, tickets and chat.

## Provision a development branch

1. In Neon, create a branch from a sanitized development baseline. Use `dev-a` for Track A or `dev-b` for Track B. Check the project, branch and database before running any SQL. A copied database can contain existing roles, active key digests and audit history. Prefer an empty database for first-time seeding.
2. Use a direct owner connection to the target database. Check the following query first. Create the login with SQL only if absent. Neon console-created roles can inherit elevated privileges. See [Neon roles](https://neon.com/docs/manage/roles).

```sql
SELECT rolname, rolcanlogin, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb
FROM pg_roles WHERE rolname = 'cordon_app';
```

For a new role, run the following as the owner. [PostgreSQL defaults new roles to `NOBYPASSRLS`](https://www.postgresql.org/docs/current/sql-createrole.html). Set its password through a secure password prompt such as `\password cordon_app` in an authenticated [psql session](https://www.postgresql.org/docs/current/app-psql.html). Do not put a password literal in SQL history. Replace `neondb` if your database has a different name.

```sql
CREATE ROLE cordon_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE neondb TO cordon_app;
GRANT USAGE ON SCHEMA public TO cordon_app;
```

3. Repeat the role query. Expect login enabled and all four privilege flags false. Check memberships and ownership separately. Stop if the role owns protected tables or can assume a privileged role. Have the database administrator fix unexpected grants before continuing. The [migrations](../gateway/alembic/versions/) grant runtime access to specific objects. Avoid blanket table or default grants.
4. In Neon's connection dialog copy two endpoints for **the same branch and database**. Use the pooled host (typically `-pooler`) for `DATABASE_URL` as `cordon_app` and the direct host for `DATABASE_ADMIN_URL` as the owner. Use `postgresql+asyncpg://` and `?ssl=require` as in the [template](../.env.example). Percent-encode reserved characters in user names and passwords. The [Alembic environment](../gateway/alembic/env.py) reads the direct URL.
5. In Upstash select an isolated Redis database. Use its `rediss://` connection URI, including credentials and port, for `REDIS_URL`. Set `REDIS_KEY_PREFIX` to `deva:` or `devb:` consistently across all workers for that branch. Changing the prefix creates a fresh set of counters. Prefixes do not prevent a shared Redis account from accessing other namespaces.

## Configure and start natively

1. Use Python 3.12, uv, Node.js 24 and npm. Follow [quickstart step 1](../README.md#native-quickstart) for dependency setup and the non-overwriting copy of `.env.example`. Edit only the private root `.env`. Keep it outside file sharing and source control. Environment variables can override file values.
2. Fill the connection fields above. Generate two independent, cryptographically random 32-byte values in a secret manager and encode each as URL-safe Base64. Assign them to `HMAC_SIGNING_SECRET` and `MASTER_ENCRYPTION_KEY`. Replace every placeholder before starting. Keep `APP_ENV=development` for the demo and `PII_SPACY_MODEL=en_core_web_sm` for the locked English model.
3. Check the [settings](../gateway/app/core/config.py). Defaults allow 60 reservations per minute and $100 estimated daily spend per tenant. Permitted MCP webhook calls and tool estimates strictly above $10 require review. Approval lifetime defaults to 15 minutes. Use JSON arrays for `MCP_ALLOWLIST` and `CORS_ALLOWED_ORIGINS`. Match `MCP_UPSTREAM` exactly to an allowed origin. The default console origin is `http://localhost:3000`.
4. Confirm the owner endpoint belongs to the intended development branch. Apply the migration chain and check the revision.

```sh
uv run --directory gateway --locked alembic upgrade head
uv run --directory gateway --locked alembic current
```

Expect `0008_vault_keys` at this revision. As the owner, inspect the table flags and verify that the eight protected tables each show both flags true.

```sql
SELECT relname, relrowsecurity, relforcerowsecurity
FROM pg_class
WHERE relnamespace = 'public'::regnamespace
  AND relname IN ('policies', 'audit_events', 'tenant_api_keys', 'hitl_approvals', 'tenant_provider_credentials', 'audit_chain_anchors', 'tenant_siem_sinks', 'tenant_oidc_providers')
ORDER BY relname;
```

5. Run the [demo CLI](../scripts/seed_demo.py) once in a private terminal with logging disabled.

```sh
uv run --directory gateway python ../scripts/seed_demo.py
```

The CLI uses the owner URL and requires `APP_ENV=development`. It cannot verify the Neon branch name. It locks the active `acme-demo` tenant row, inserts missing policies by name and skips existing actors, including revoked keys. Store the printed UUID and newly generated keys immediately. No raw keys are stored by the CLI. A rerun cannot recover a lost key or reset an edited policy. An inactive tenant or insufficient owner privileges needs investigation before retrying.

6. Start the [three native processes](../README.md#native-quickstart) in separate terminals. The sandbox listens on 8000 and the gateway on 8001. The web app defaults to the gateway on 8001. For another gateway address, set `NEXT_PUBLIC_GATEWAY_URL` in the ignored `web/.env.local` per the [web template](../web/.env.example) and restart development or rebuild production. Browser-visible settings must contain no secrets.
7. Check [liveness](http://127.0.0.1:8001/healthz) and [readiness](http://127.0.0.1:8001/readyz). Expect HTTP 200 and both readiness fields `ok`. A 503 with `database` or `redis` marked `unavailable` calls for checking that endpoint, TLS settings and credentials. Readiness probes a database query and Redis ping. Verify migrations and sandbox reachability with the [profile and audit requests](../README.md#invoke-and-verify-with-curl).

## Migrate isolated branches

Run this procedure separately for dev-a and dev-b, using the same reviewed Git revision and a separate shell or secret profile for each branch. Migrating one Neon branch leaves the other unchanged.

1. Record the branch and restore point. Check for environment overrides of the private file without displaying their values. Match the restricted pooled URL and direct owner URL to the same database. Confirm the Redis prefix and checkpoint directory or bucket belong to this branch.
2. Stop competing migration jobs. Inspect the local head and database revision. For a new empty database, `current` can return no revision.

```sh
uv run --directory gateway --locked alembic heads
uv run --directory gateway --locked alembic current
uv run --directory gateway --locked alembic history
```

3. Expect a single local head, `0008_vault_keys`. Stop on an unknown database revision or multiple heads. For a known ancestor, review the pending [migration files](../gateway/alembic/versions/), then run `uv run --directory gateway --locked alembic upgrade head` once. From v1.0.0, review 0007 for OIDC and 0008 for vault metadata. Keep prior read keys available.
4. Repeat `current` and the eight-table check above. Confirm the restricted role still has no bypass privilege. Remove owner access from serving processes, restart with branch-specific settings and check readiness and authenticated audit access. Record the revision before switching profiles.
5. If migration fails, pause the rollout and preserve the error without connection details. Check grants and the actual revision before retrying. Never stamp an unverified schema or downgrade to recover credentials. Restore a known-good copy if necessary.

## Exercise a review

Connect the `demo-admin` Admin key to the console. Enter the `demo` Agent key, tenant UUID and role `reader` in Playground. The seeded SQL rule permits the exact query `SELECT * FROM customers`. The profile fixture should mask email, phone and SSN.

1. Choose **HITL Hold & Replay Test**. Expect HTTP 202 for `https://example.invalid/hook`, with `approval_hold.approval_id` and an expiry.
2. In [HITL Queue](http://localhost:3000/hitl), compare actor, tool, reason, redacted arguments and digest. Reject unexpected requests. Keep review notes free of personal data. The [admin routes](../gateway/app/admin/router.py) record the decision and the [repository](../gateway/app/hitl/repository.py) appends its review event in the same transaction.
3. After approval, return to the same Playground session and choose **Replay Approved Call**. A programmatic caller sends the original fields with `hitl_approval_id` or `X-Approval-ID`. Conflicting IDs yield 422. Policy runs again. An expired, consumed or mismatched approval cannot authorize execution. The simulator reports no external delivery.
4. Check the [audit viewer](http://localhost:3000/audit). For 401 check the single credential and key status. For 403 inspect `policy_decision.reason` when present, identity, role and budget. Preserve `X-Request-ID` for diagnostics. After a timeout, reconcile downstream state before retrying a side effect.

## Tenant access and policy rollout

1. On the [v1.1.0 EC2 host](../infra/terraform/README.md), check cloud-init, the service and HTTPS readiness before onboarding. Keep DNS pointed at the current public IP. Run migrations from a separate trusted workstation.
2. Use a tenant admin key to configure `POST /v1/admin/oidc` with `issuer_url`, `jwks_uri`, `audience`, `role_claim` and `role_mapping_json`. Map issuer-controlled group names to `viewer`, `operator` or `admin`. Verify RS256 or ES256 tokens have a key ID and signed `tenant_id` UUID, issuer, audience, subject, expiry and not-before claims. Use the [API contract](contracts/gateway-v1.yaml) for exact field names.
3. In Connect admin, paste the OIDC bearer token and verify the badge and `GET /v1/admin/me`. A viewer can list policies, an operator can also review holds and an admin can change configuration. Check unmapped groups return 403. If access breaks, use the retained admin key to disable the provider with `PATCH /v1/admin/oidc/{id}` and `{"is_active":false}`.
4. Use [GitOps](GITOPS.md) to validate locally, review the tenant plan and apply from a trusted runner. Confirm a second plan shows no changes. Keep pruning disabled unless the bundle owns all tenant policies. The CLI expects an origin, so use a trusted direct gateway origin or a dedicated proxy that forwards `/v1/`. Caddy's console `/api` prefix is not accepted by this CLI.

## Rotate secrets

**First determine the affected material.** Inventory all workers, clients, databases, backups and credential versions. Freeze writes before a signing-key change. Preserve a verified snapshot and a separately protected tenant head and count. Use a secret manager and restart all affected processes to clear cached settings.

### HMAC_SIGNING_SECRET

The same secret drives [API key lookup](../gateway/app/middleware/auth.py), [audit HMACs](../gateway/app/audit/writer.py) and [checkpoint signatures](../gateway/app/audit/anchors.py). Replacing it in place makes existing API keys unresolvable and historical events fail verification with the new secret. The application has no key IDs, multi-key verifier or online rotation command.

- **Disposable development branch.** Archive the old branch and its verification material under separate restricted access. Prepare a fresh empty database, isolated Redis namespace and new signing secret. Migrate and seed, redistribute new credentials privately, verify invocation and audit status, then retire old access. Keep the histories separate.
- **History must survive.** Pause the cutover until an approved migration supports old and new verification keys and replacement API credentials. Rehearse recovery on a copy. Never rewrite existing hashes to make verification green. If a key was exposed, restrict access immediately and treat evidence signed during the exposure as suspect.
- **Rollback.** Before new writes, restore the previous matching configuration and database only if the old secret is still trusted. After new writes, isolate both histories and reconcile with the incident owner before resuming. Never reactivate a compromised key.

### MASTER_ENCRYPTION_KEY

Each [vault](../gateway/app/llm/vault.py) write uses a new AES-256-GCM data key. The active local or AWS key wraps the data key. The [rotation CLI](../scripts/rotate_vault_keys.py) re-encrypts provider and SIEM rows without changing the provider token or webhook signing secret.

**One-time upgrade.** From the root run `uv run --directory gateway alembic upgrade head`. Keep the original master key available. Drain old binaries before enabling v2 writes. Old binaries cannot read split envelopes. Use a blue-green cutover or briefly suspend vault writes during this first deployment.

**Rolling rotation on v2**

1. Back up both tables and retain the corresponding keys. Preload the new key for reading on every replica while the old key still handles writes. For local keys, use `MASTER_ENCRYPTION_KEYS_PREVIOUS` with comma-separated URL-safe Base64 keys or a JSON object of label to Base64 value. Each key must contain 32 random bytes. Labels are informational. Restart replicas in batches to reload settings.
2. Switch writers to the new `MASTER_ENCRYPTION_KEY` with the old one in the previous list. Keep both readable throughout rollout. For AWS, use `KMS_PROVIDER=aws_kms`, an immutable symmetric key ID or key ARN in `AWS_KMS_KEY_ID`, and `AWS_REGION`. Supply `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and, for temporary credentials, `AWS_SESSION_TOKEN` through secure configuration. Grant Encrypt and Decrypt on the active key and Decrypt on previous keys. Preload additional same-region IDs in `AWS_KMS_PREVIOUS_KEY_IDS` separated by commas. Keep local keys for legacy reads. Only override `AWS_KMS_ENDPOINT` with a trusted HTTPS origin without a trailing slash. Private endpoints require explicit `ALLOW_PRIVATE_UPSTREAMS=true`.
3. Once all writers have switched, run the following from the repository root. Dry run counts metadata mismatches without decryption or KMS calls. The displayed version is a fingerprint of the local key or immutable AWS key identifier. Automatic AWS key-material rotation leaves this identifier unchanged. Optionally add `--tenant-id UUID` to scope either command and `--target-kek-version VERSION` to abort on a configuration mismatch.

   ```sh
   uv run --directory gateway python ../scripts/rotate_vault_keys.py --dry-run
   uv run --directory gateway python ../scripts/rotate_vault_keys.py
   ```

4. Each row is locked, written and decrypted for comparison within its own transaction. Failed rows roll back and the command exits nonzero. Restore missing read keys or permissions and retry. Confirm zero planned and failed rows, verify provider access and a signed delivery, then remove retired read keys from the running fleet. Keep recovery keys for retained backups. To roll back a key change, retain both read keys, restore the previous writer and rerun rotation. This procedure does not rotate the HMAC signing secret.

## Publish audit checkpoints

The default `AUDIT_ANCHOR_BACKEND=none` performs no storage requests. For an offline rehearsal, set `AUDIT_ANCHOR_BACKEND=local_file` and restart the gateway. The default directory is the ignored `.audit-anchors/` at the repository root. Use `AUDIT_ANCHOR_LOCAL_DIR` for an absolute, private, persistent location outside the repository. All workers and the job must share the same storage, signing secret and settings. The local filesystem must support hard links.

1. Generate at least one audit event. In Audit Log choose **Anchor Chain Head** or call `POST /v1/admin/audit/anchor` with a tenant Admin key. A 409 means disabled storage, no events or inconsistent evidence. A 503 indicates storage or dependency failure. Investigate before retrying.
2. Inspect `GET /v1/admin/audit/anchors?limit=50&offset=0`. Receipts are newest sequence first. A retry against the same backend and sequence reuses the signed object and receipt. External publication precedes database commit, so a failed receipt insert can leave valid external evidence.
3. Choose **Verify Hash Chain** or call `POST /v1/admin/audit/verify`. Check both `verified` and `anchor_status`. The original `status`, `event_count` and `chain_head_hash` remain available.

| Anchor status | Action |
| --- | --- |
| `verified` | The signed checkpoint matches its historical row. Require overall `verified=true` too. |
| `not_anchored` | Only the internal chain was checked. Confirm backend selection and publish the first checkpoint. |
| `tail_truncated` | The retained sequence is below the checkpoint. Preserve evidence immediately. |
| `mismatch` | Investigate the signature, tenant, file name and event hash. |
| `sink_unavailable` | Verification is incomplete even if legacy status is valid. Check access, connectivity and missing or stale objects. |

For nightly execution, schedule the following from the checkout root using the restricted runtime role. The job skips empty histories, reports per-tenant failures and exits nonzero on failure. Disabled mode exits successfully without work. Monitor receipt age independently. Verification scans each tenant's retained history.

```sh
uv run --directory gateway python ../scripts/anchor_audit_heads.py
```

### Optional S3-compatible storage

Only enable this mode after reviewing storage and request costs. Tests use mocks. Set `AUDIT_ANCHOR_BACKEND=s3_compatible`, an HTTPS origin without a trailing slash in `AUDIT_ANCHOR_S3_ENDPOINT`, the bucket in `AUDIT_ANCHOR_S3_BUCKET`, and the matching `AUDIT_ANCHOR_S3_REGION` (auto for R2). Provide `AUDIT_ANCHOR_S3_ACCESS_KEY_ID` and `AUDIT_ANCHOR_S3_SECRET_ACCESS_KEY` through a secret manager. Use a dedicated bucket per environment. Grant only prefix-scoped list, read and conditional create permissions under `anchors/v1/`, plus retention permission if required.

Use path-style SigV4 and a general-purpose bucket supporting lexicographic [ListObjectsV2](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html). Inverted sequence names put the newest checkpoint first. For buckets with [Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html), pair `AUDIT_ANCHOR_S3_LOCK_MODE=GOVERNANCE` or `COMPLIANCE` with positive `AUDIT_ANCHOR_S3_RETENTION_DAYS`. Confirm retention policy before enabling irreversible locks. Leave mode `none` and days zero for providers without these headers. Review [R2 compatibility](https://developers.cloudflare.com/r2/api/s3/api/) separately. When moving stores, copy and validate existing evidence before switching all processes. Do not disable verification to hide an outage.

### Recover external evidence

1. On `sink_unavailable`, preserve the latest known receipt, external object versions and database snapshot. Check the selected backend, directory mount or bucket, tenant prefix, read/list permissions, DNS and TLS. An older external sequence than the newest stored receipt also blocks verification.
2. On `mismatch` or `tail_truncated`, follow the [incident procedure](#respond-to-a-verification-alert) before making changes. Stop scheduled publication. Do not regenerate missing evidence from a suspect database.
3. Restore independently trusted object versions into an isolated copy of the store. Preserve the original names and bytes. Use the matching signing key and tenant history. Compare the checkpoint hash at its **anchored sequence**, even if newer events exist. If the database is behind, reconcile a verified database backup and downstream actions before resuming writes.
4. Require `verified=true` and `anchor_status=verified` with the recovered store enabled. Reconcile missing receipts against external objects. Publication signs the current head, so a later publication cannot recreate proof of an earlier missing tail. If the evidence is irrecoverable, record the gap and obtain incident-owner approval before establishing a new baseline.

## Respond to a verification alert

1. **Classify.** With the tenant Admin key, repeat `POST /v1/admin/audit/verify` using the [curl example](../README.md#invoke-and-verify-with-curl). Distinguish a 401, 403 or 503 from a successful HTTP response with `status=tampered`. Capture UTC time, tenant ID, request ID, revision, status, event count and reported head. Treat the reported head as untrusted.
2. **Contain.** Escalate to the security and database owners. Suspend affected invocations and review actions at the ingress or stop the affected workers. Preserve a restricted snapshot, deployment records and key-version history before recovery. Keep secrets and raw data out of the incident ticket.
3. **Compare.** Confirm the branch, tenant and signing-secret version. Inspect `GET /v1/admin/audit?limit=50&offset=0` and subsequent pages in newest-first order. On a protected copy, verify events in ascending sequence with the appropriate trusted key. Locate the first missing sequence, wrong predecessor or invalid digest. Check for restores and privileged changes.
4. **Check for rollback.** Compare any separately stored trusted hash at its original sequence. A shorter chain or different hash at that sequence needs investigation even when the endpoint reports `valid`. An empty chain returns count zero and a zero genesis hash. Without an external checkpoint, document the uncertainty about missing tail events. See the [threat model](SECURITY.md).
5. **Recover.** Keep original evidence intact. Validate a known-good recovery copy against independent records, reconcile later tool actions and approvals, and resolve credential exposure. Resume only after the incident owner approves a verified recovery. Repeat verification and preserve a fresh external checkpoint. Configure alerting and job scheduling outside the gateway.

## Operate SIEM webhooks

Open **Audit Log > SIEM Webhooks** or use the [admin routes](../gateway/app/admin/siem.py). Store a separate signing secret per destination. Use a public HTTPS endpoint with no embedded credentials, query or fragment. The admin view exposes the URL and last four secret characters. Keep secrets out of the URL and name.

1. Register a sink with `POST /v1/admin/siem`. The API accepts `is_active=false` to stage a receiver. The console creates active sinks. **Send Test Event** posts a real signed synthetic event even while paused. Obtain receiver approval before using it.
2. At the receiver, read the original body bytes. Sign the ASCII value of `X-CordonPlane-Timestamp` (Unix seconds), a literal period and those bytes using HMAC-SHA256 with the webhook secret. Compare `sha256=` plus lowercase hex against `X-CordonPlane-Signature` in constant time. Enforce a local freshness window and deduplicate by event ID. Re-serializing JSON can invalidate a signature.
3. Check `GET /v1/admin/siem` for `last_delivery_at` and `last_delivery_status`. A successful admin test request can report a failed downstream delivery. Check `http_code` in the test result. A null code means no HTTP status was available.

| Symptom | Next check |
| --- | --- |
| HTTP 422 while configuring | Check name, secret format and URL. All resolved addresses must be public. Check for private DNS answers and blocked metadata addresses. |
| `failed` | Check the exact destination, certificate, receiver logs, signature and clock. Redirects are never followed. Confirm the configured key provider can unwrap this sink. |
| `timeout` | Each outbound HTTP attempt has a two-second deadline. Acknowledge promptly after durable receipt. Transport errors, timeouts, HTTP 408, 429 and server errors can trigger two retries with 100 and 200 ms backoff. |
| Missing or stale events | Check active status, gateway restarts and queue warnings. Look for delayed or reordered events before declaring a gap. The status field records only the latest delivery result per sink. |

For rotation, coordinate receiver acceptance of both secrets during cutover, PATCH the sink with a new `signing_secret`, verify a signed test and retire the previous secret. The gateway stores one current secret per sink. Pause automatic forwarding with `is_active=false` when needed. Already running deliveries can finish.

**Backfill gaps.** Compare receiver sequences with `GET /v1/admin/audit`. Download the visible range with **Export NDJSON**, or request `GET /v1/admin/audit/export?format=ndjson&from_seq=1&to_seq=1000&limit=1000` using a tenant admin key. Bounds are inclusive. The default limit is 1,000 and the maximum is 10,000. Advance from the last sequence plus one. Validate ordering and use a trusted receiver import process. The download contains selected metadata without webhook headers. No automatic replay job exists.

## Investigate a readiness failure

On a 503, record the UTC time, request ID and unavailable dependency. Look for a
`cordonplane.readiness` warning with the dependency, reason and duration in ms.
A `deadline` means the gateway's five-second probe budget expired. A `timeout`
came from the client or connection pool. A `connection` indicates a recognized
connection exception, `negative` a false check result and `error` another exception.
The warning omits exception text. Keep connection strings and credentials private.

Compare changes in `cordonplane_readiness_failures_total` by dependency and reason
with `cordonplane_readiness_duration_seconds` by dependency on the same worker.
Durations include failed attempts. Counters reset on restart. The probes run in
parallel. Record the first failure before retrying. Use `/healthz` during an idle
test because calling `/readyz` can wake the database.

## Configure metrics and tracing

- Use `LOG_FORMAT=json` and `LOG_LEVEL=INFO` for correlated access logs. Match the returned `X-Request-ID` to the log entry. Restrict access to tenant and request identifiers.
- Set a dedicated `METRICS_AUTH_TOKEN` in the gateway and scraper, then restart workers. Scrape `GET /metrics` with `Authorization: Bearer <metrics-token>`. A 401 indicates a missing or invalid token. With an empty token production returns 404 and other environments allow unauthenticated access. Limit ingress to scrapers.
- Scrape each process. Counters reset on restart. Watch `cordonplane_requests_total`, `cordonplane_pii_redactions_total`, `cordonplane_budget_rejections_total` and `cordonplane_hitl_events_total`. Compare `cordonplane_request_duration_seconds` with `cordonplane_pipeline_overhead_seconds`. The latter subtracts upstream waits and **includes Presidio**. The 50 ms deterministic benchmark removes that stage too.
- Leave `OTEL_EXPORTER_OTLP_ENDPOINT` empty to disable export. For an approved collector set its trusted base URL and `OTEL_SERVICE_NAME`, then restart. The exporter appends `/v1/traces`. Check service name, collector path, connectivity and trace IDs if spans are absent. Use the [stage instrumentation](../gateway/app/core/telemetry.py) to distinguish enabled tracing from ordinary request logging.

## Native verification

Run from the repository root. With a populated private configuration, the marker filter excludes live integration tests. For CI-equivalent offline execution in a clean checkout, leave `DATABASE_URL` unset and the root `.env` absent, then omit the marker filter. The [test fixture](../gateway/tests/conftest.py) consults the file if the variable is absent.

```sh
uv run --directory gateway --locked ruff check .
uv run --directory gateway --locked mypy app
uv run --directory gateway --locked pytest -q -m "not integration"
cd web
npm run lint
npx tsc --noEmit
npm run build
cd ..
```

These commands regenerate tracked reports. Review changes before committing machine-specific timings.

```sh
uv run --directory gateway --locked python ../evals/e2e_benchmark.py
uv run --directory gateway --locked python ../evals/load_test.py
```

See [gateway CI](../.github/workflows/ci.yml), [web CI](../.github/workflows/web-ci.yml), [security CI](../.github/workflows/security-ci.yml) and [remote image checks](../.github/workflows/docker-ci.yml). An image build does not validate live cloud credentials.
