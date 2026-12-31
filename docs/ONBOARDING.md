# Self-host CordonPlane and onboard your first tenant

Use one reviewed commit for migration, deployment and verification. Keep traffic private until the checks below pass. Run commands from the repository root.

## 1. What you need

- Prepare Python 3.12 with `uv`, Node.js 24 with npm, PostgreSQL 18 and dedicated Redis. Use the [locked installation steps](../README.md#1-install-dependencies).
- Choose a [deployment layout](DEPLOYMENT.md). Provide HTTPS for the gateway and console. Keep the synthetic MCP sandbox private, or configure a reviewed tool upstream.
- Set up a secret manager with separate access for migration operators and runtime services. Start with tenant API keys and local vault wrapping. OIDC, AWS KMS, SIEM and S3 anchoring are optional.

## 2. Separate runtime and migration access

Use the [gateway settings template](../.env.example) for field names. Set `APP_ENV=production`. Follow the [role and grant checks](RUNBOOK.md#provision-a-development-branch) on a clean production database. Require TLS and confirm both connections target that same database.

| Process | DATABASE_URL | DATABASE_ADMIN_URL |
| --- | --- | --- |
| Gateway | Restricted `cordon_app` (pooled on Neon) | Repeat the restricted URL |
| Migration job only | Same restricted URL | Direct owner connection |

Verify that `cordon_app` has `NOBYPASSRLS`, no superuser rights and no privileged memberships. Never give the running gateway owner credentials.

Set `REDIS_URL` and a unique `REDIS_KEY_PREFIX` per environment. Prefixes separate names only. They provide no access control or quota isolation.

Match `MCP_UPSTREAM` to an entry in `MCP_ALLOWLIST` and restrict `CORS_ALLOWED_ORIGINS` to the console origin. Set the browser-visible `NEXT_PUBLIC_GATEWAY_URL` at build time using the [web template](../web/.env.example). Keep secrets out of browser settings.

## 3. Create secrets, migrate and provision the first tenant

1. Generate **three independent random 32-byte values** in the secret manager. Encode each as URL-safe Base64. Assign one each to `MASTER_ENCRYPTION_KEY`, `HMAC_SIGNING_SECRET` and `METRICS_AUTH_TOKEN`. Give the scraper only the metrics token.
2. Back up the database. In a [protected migration job](DEPLOYMENT.md#apply-migrations-before-routing-traffic) with the checkout and locked dependencies, run:

   ```sh
   uv run --directory gateway --locked alembic upgrade head
   uv run --directory gateway --locked alembic current
   ```

3. Expect `0008_vault_keys (head)` at this revision. Run only the [runbook's RLS query](RUNBOOK.md#configure-and-start-natively). Require **eight rows**, each with both `relrowsecurity` and `relforcerowsecurity` true. Stop on any mismatch. Remove owner access after migration.
4. **Never run [seed_demo.py](../scripts/seed_demo.py) in production.** It is development-only. There is no built-in production bootstrap account. Have an authorized administrator use a reviewed provisioning process to create the tenant, separate admin and agent identities, and least-privilege policies. Deliver credentials privately. If that process is missing, pause onboarding.
5. Deploy with the restricted runtime settings. Confirm the intended tenant and permissions before enabling integrations.

## 4. Enable optional integrations individually

The [offline scorecard](../evals/reports/latest_scorecard.md) and [load report](../evals/reports/load_report.md) use local substitutes. Unit tests and mocks cannot validate your cloud permissions, network paths or recovery controls. Verify each enabled integration in your own environment with synthetic data.

- **OIDC and RBAC:** [Map signed claims](RUNBOOK.md#tenant-access-and-policy-rollout) to viewer, operator or admin. Test an allowed action and a forbidden action for each restricted role. Retain a recovery admin key.
- **GitOps:** Adapt the [starter bundle](../examples/policies/starter-bundle.yaml). [Validate, review the plan and apply](GITOPS.md) to the intended tenant. Confirm a second plan is empty. Leave pruning off unless the bundle owns every policy.
- **AWS KMS:** [Rehearse vault rotation](RUNBOOK.md#rotate-secrets). Review the dry run, then verify real wrapping and recovery in your account. Retain old read keys for existing rows and backups.
- **SIEM:** [Configure an HTTPS sink](RUNBOOK.md#operate-siem-webhooks). Send a synthetic event and verify its signature and timestamp at the receiver.
- **S3:** [Publish a checkpoint](RUNBOOK.md#publish-audit-checkpoints) after an audited event. Confirm independent readback, retention and scheduled publication.

## 5. Verify on day one

1. Require HTTP 200 from `GET /healthz` and `GET /readyz`. Readiness must report both `database` and `redis` as `ok`. For intermittent failures, use a bounded [readiness soak](../scripts/deployment/readiness_soak.py).
2. From an authorized scraper, check [metrics access](RUNBOOK.md#configure-metrics-and-tracing). Require 401 without credentials and 200 from `GET /metrics` with the dedicated bearer token.
3. Run [smoke_deploy.py](../scripts/smoke_deploy.py) using the [release commands](RELEASE.md#verify-the-live-deployment) and final HTTPS URLs. With `CORDON_ADMIN_KEY` unset, expect anonymous policy access to return 401 or 403 and the web URL to return 200 directly. Repeat with the tenant admin key injected privately, then clear it. Require exit 0 both times.
4. Inspect the authenticated `POST /v1/admin/audit/verify` result. Require `status=valid` and `verified=true`. Check `anchor_status` separately against your configuration. On failure, [preserve evidence and investigate](RUNBOOK.md#respond-to-a-verification-alert). Record the commit, UTC time and outcomes without credentials.

## 6. Before accepting production traffic

- Keep encrypted backups off-host. Protect passphrases and recovery keys separately. Rehearse restoration with matching vault and signing material.
- Assign an on-call owner. Test [monitoring and alerts](../deploy/observability/README.md) for service failures and track checkpoint freshness and delivery failures where enabled.
- **Do not replace `HMAC_SIGNING_SECRET` in place.** It drives API key lookup, audit HMACs and checkpoint signatures. Existing keys would stop resolving and prior evidence would fail verification under the new secret. There is no online multi-key verifier. Freeze writes and follow the [rotation procedure](RUNBOOK.md#rotate-secrets). If history must survive, wait for an approved migration and replacement credentials.
- Review the [threat model](SECURITY.md) and complete an independent security review before processing sensitive or regulated workloads.
