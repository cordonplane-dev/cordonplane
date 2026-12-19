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
3. Check the [settings](../gateway/app/core/config.py). Defaults allow 60 reservations per minute and $100 estimated daily spend per tenant. Permitted webhooks and estimates strictly above $10 require review. Approval lifetime defaults to 15 minutes. Use JSON arrays for `MCP_ALLOWLIST` and `CORS_ALLOWED_ORIGINS`. Match `MCP_UPSTREAM` exactly to an allowed origin. The default console origin is `http://localhost:3000`.
4. Confirm the owner endpoint belongs to the intended development branch. Apply the migration chain and check the revision.

```sh
uv run --directory gateway --locked alembic upgrade head
uv run --directory gateway --locked alembic current
```

Expect `0005_audit_chain_anchors` at this revision. As the owner, inspect the table flags and verify that the six protected tables each show both flags true.

```sql
SELECT relname, relrowsecurity, relforcerowsecurity
FROM pg_class
WHERE relnamespace = 'public'::regnamespace
  AND relname IN ('policies', 'audit_events', 'tenant_api_keys', 'hitl_approvals', 'tenant_provider_credentials', 'audit_chain_anchors')
ORDER BY relname;
```

5. Run the [demo CLI](../scripts/seed_demo.py) once in a private terminal with logging disabled.

```sh
uv run --directory gateway python ../scripts/seed_demo.py
```

The CLI uses the owner URL and requires `APP_ENV=development`. It cannot verify the Neon branch name. It locks the active `acme-demo` tenant row, inserts missing policies by name and skips existing actors, including revoked keys. Store the printed UUID and newly generated keys immediately. No raw keys are stored by the CLI. A rerun cannot recover a lost key or reset an edited policy. An inactive tenant or insufficient owner privileges needs investigation before retrying.

6. Start the [three native processes](../README.md#native-quickstart) in separate terminals. The sandbox listens on 8000 and the gateway on 8001. The web app defaults to the gateway on 8001. For another gateway address, set `NEXT_PUBLIC_GATEWAY_URL` in the ignored `web/.env.local` per the [web template](../web/.env.example) and restart development or rebuild production. Browser-visible settings must contain no secrets.
7. Check [liveness](http://127.0.0.1:8001/healthz) and [readiness](http://127.0.0.1:8001/readyz). Expect HTTP 200 and both readiness fields `ok`. A 503 with `database` or `redis` marked `unavailable` calls for checking that endpoint, TLS settings and credentials. Readiness probes a database query and Redis ping. Verify migrations and sandbox reachability with the [profile and audit requests](../README.md#invoke-and-verify-with-curl).

## Exercise a review

Connect the `demo-admin` Admin key to the console. Enter the `demo` Agent key, tenant UUID and role `reader` in Playground. The seeded SQL rule permits the exact query `SELECT * FROM customers`. The profile fixture should mask email, phone and SSN.

1. Choose **HITL Hold & Replay Test**. Expect HTTP 202 for `https://example.invalid/hook`, with `approval_hold.approval_id` and an expiry.
2. In [HITL Queue](http://localhost:3000/hitl), compare actor, tool, reason, redacted arguments and digest. Reject unexpected requests. Keep review notes free of personal data. The [admin routes](../gateway/app/admin/router.py) record the decision and the [repository](../gateway/app/hitl/repository.py) appends its review event in the same transaction.
3. After approval, return to the same Playground session and choose **Replay Approved Call**. A programmatic caller sends the original fields with `hitl_approval_id` or `X-Approval-ID`. Conflicting IDs yield 422. Policy runs again. An expired, consumed or mismatched approval cannot authorize execution. The simulator reports no external delivery.
4. Check the [audit viewer](http://localhost:3000/audit). For 401 check the single credential and key status. For 403 inspect `policy_decision.reason` when present, identity, role and budget. Preserve `X-Request-ID` for diagnostics. After a timeout, reconcile downstream state before retrying a side effect.

## Rotate secrets

**First determine the affected material.** Inventory all workers, clients, databases, backups and credential versions. Freeze writes before a signing-key change. Preserve a verified snapshot and a separately protected tenant head and count. Use a secret manager and restart all affected processes to clear cached settings.

### HMAC_SIGNING_SECRET

The same secret drives [API key lookup](../gateway/app/middleware/auth.py) and [audit HMACs](../gateway/app/audit/writer.py). Replacing it in place makes existing API keys unresolvable and historical events fail verification with the new secret. The application has no key IDs, multi-key verifier or online rotation command.

- **Disposable development branch.** Archive the old branch and its verification material under separate restricted access. Prepare a fresh empty database, isolated Redis namespace and new signing secret. Migrate and seed, redistribute new credentials privately, verify invocation and audit status, then retire old access. Keep the histories separate.
- **History must survive.** Pause the cutover until an approved migration supports old and new verification keys and replacement API credentials. Rehearse recovery on a copy. Never rewrite existing hashes to make verification green. If a key was exposed, restrict access immediately and treat evidence signed during the exposure as suspect.
- **Rollback.** Before new writes, restore the previous matching configuration and database only if the old secret is still trusted. After new writes, isolate both histories and reconcile with the incident owner before resuming. Never reactivate a compromised key.

### MASTER_ENCRYPTION_KEY

The [provider vault](../gateway/app/llm/vault.py) uses this key to wrap per-credential encryption keys. Replacing it alone makes existing envelopes unreadable. Before rotation, inventory credentials and backups, pause writes and rehearse a controlled rewrap or re-provisioning of provider credentials on a copy. There is no automatic rewrap command. Verify provider access before retiring the old key and preserve the matching key version for protected backups. See the [deployment checklist](DEPLOYMENT.md).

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

## Respond to a verification alert

1. **Classify.** With the tenant Admin key, repeat `POST /v1/admin/audit/verify` using the [curl example](../README.md#invoke-and-verify-with-curl). Distinguish a 401, 403 or 503 from a successful HTTP response with `status=tampered`. Capture UTC time, tenant ID, request ID, revision, status, event count and reported head. Treat the reported head as untrusted.
2. **Contain.** Escalate to the security and database owners. Suspend affected invocations and review actions at the ingress or stop the affected workers. Preserve a restricted snapshot, deployment records and key-version history before recovery. Keep secrets and raw data out of the incident ticket.
3. **Compare.** Confirm the branch, tenant and signing-secret version. Inspect `GET /v1/admin/audit?limit=50&offset=0` and subsequent pages in newest-first order. On a protected copy, verify events in ascending sequence with the appropriate trusted key. Locate the first missing sequence, wrong predecessor or invalid digest. Check for restores and privileged changes.
4. **Check for rollback.** Compare any separately stored trusted hash at its original sequence. A shorter chain or different hash at that sequence needs investigation even when the endpoint reports `valid`. An empty chain returns count zero and a zero genesis hash. Without an external checkpoint, document the uncertainty about missing tail events. See the [threat model](SECURITY.md).
5. **Recover.** Keep original evidence intact. Validate a known-good recovery copy against independent records, reconcile later tool actions and approvals, and resolve credential exposure. Resume only after the incident owner approves a verified recovery. Repeat verification and preserve a fresh external checkpoint. Configure alerting and job scheduling outside the gateway.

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

See [gateway CI](../.github/workflows/ci.yml), [web CI](../.github/workflows/web-ci.yml) and [remote image checks](../.github/workflows/docker-ci.yml). An image build does not validate live cloud credentials.
