# Deploy CordonPlane

Use an isolated hosted demo for evaluation or a Linux VM for a single-host deployment. Run container commands only on the Linux host or in CI. Native Windows verification uses Python, uv and the existing web toolchain.

| Path | Public entry points | Sandbox | Cost boundary |
| --- | --- | --- | --- |
| Render demo | Gateway web service and separate console | Loopback inside one container | Eligible for free web compute, subject to quotas and memory |
| [Render Blueprint](../render.yaml) | Gateway web service and separate console | Private service on the same regional network | The sandbox uses paid Starter compute |
| [VM Compose](../deploy/docker-compose.prod.yml) | Caddy on ports 80 and 443 | Internal network shared with the gateway | Your VM, domain and external services |

[Render's free plan](https://render.com/docs/free) excludes private services. A free web service can send private requests but cannot receive them. The two-service Blueprint therefore incurs charges. Review costs before applying it. No path provisions a cloud account, DNS, database, provider subscription or managed backups automatically.

## Personal portfolio demo

Open the [security console](https://cordonplane-console.vercel.app) and wait for **Gateway online**. The public overview shows service health and an offline benchmark. Tenant data requires authorization. Leave **Connect admin** closed for a public walkthrough.

The demo uses the production branch of a separate Neon project (`cordonplane-portfolio`). To stay on the free plan, it shares the development Upstash instance. `REDIS_KEY_PREFIX=prod:` separates key names, but credentials, memory and quotas remain shared. For production, follow [Before launch](#before-launch) and use a dedicated Redis database.

If the gateway is asleep, open [liveness](https://cordonplane-gateway.onrender.com/healthz), then [readiness](https://cordonplane-gateway.onrender.com/readyz) to check PostgreSQL and Redis. The gateway root can return 404. On 29 December 2026 at revision `2e4374d`, the first health request took 92.95 seconds, the next took 0.32 seconds and readiness took 2.11 seconds. All three returned HTTP 200. These timings come from one run. Render Free limits the container to 512 MB of RAM. Peak memory usage has yet to be recorded.

The operator tested a synthetic reader against the loopback sandbox. The gateway denied access to `demo-002` and returned `demo-001` with email, phone and SSN masked. Both audit events matched and the internal chain verified. External anchoring, SIEM delivery, hosted OIDC and paid model calls were outside this demonstration.

Keep the [starter bundle](../examples/policies/starter-bundle.yaml) unapplied on this tenant. The reviewed plan proposed three additional rules. The existing reader's display name also needs a reviewed transition before it can be managed by the [GitOps CLI](GITOPS.md).

## v1.2.0 deployment choices

The [AWS Terraform blueprint](../infra/terraform/README.md) prepares the host for Path B. Complete the private environment handoff and DNS setup before starting Caddy. Use the published `v1.2.0` tag or a reviewed commit. The optional instance profile does not supply credentials to the current gateway client.

Keep an admin key available while configuring [OIDC roles](RUNBOOK.md#tenant-access-and-policy-rollout). Verify the signed tenant claim and role mapping before enabling operator access. Run the [GitOps plan](GITOPS.md) against the intended tenant before applying policies. For AWS vault wrapping, configure the regional key and signing credentials following the [rotation procedure](RUNBOOK.md#rotate-secrets). Preserve local read keys until every legacy row and backup is accounted for.

## Before launch

- [ ] Create a dedicated Neon production branch from a clean baseline. Use the [role and grant checks](RUNBOOK.md#provision-a-development-branch) on that branch. Give `cordon_app` its own production password, `NOBYPASSRLS` and no privileged memberships. Never use the owner for runtime requests.
- [ ] Use an isolated Upstash database with a `rediss://` URI and `REDIS_KEY_PREFIX=prod:`. Prefixes alone do not isolate credentials. Test network access from the actual deployment region.
- [ ] Generate fresh, independent 32-byte random values in a secret manager. Encode each as URL-safe Base64. Never reuse dev-a or dev-b secrets, API keys, encrypted vault records or connection URLs. Rotate credentials exposed during setup before accepting traffic.
- [ ] Back up and test recovery of the database and matching secret versions. On an existing deployment, **do not overwrite either key in place**. The default local vault uses the master key to unwrap provider and SIEM credentials. The HMAC key authenticates API keys and signs audit events and external checkpoints. Follow the [rotation procedure](RUNBOOK.md#rotate-secrets) and preserve an independent audit checkpoint.
- [ ] Set resource limits and restrict administrative access at the edge. Keep runtime secrets out of source control, build arguments, browser variables, CI logs and support tickets. Confirm that the sandbox contains only fixtures.

### Runtime settings

Use the [template](../.env.example) for field names. Replace all development defaults below. Both deployment paths set the tool connection and production mode. Store restricted runtime values separately from migration credentials.

| Setting | Production value |
| --- | --- |
| `APP_ENV` | `production` |
| `DATABASE_URL` | Pooled restricted `postgresql+asyncpg://` URL ending in `?ssl=require`. Encode reserved password characters. |
| `DATABASE_ADMIN_URL` | In the runtime environment, repeat the restricted URL. Supply the direct owner URL only to the separate migration process. Both URLs require TLS. |
| `REDIS_URL` | Upstash TLS URI. Use the URI directly. |
| `MASTER_ENCRYPTION_KEY` and `HMAC_SIGNING_SECRET` | Two separate values from the checklist. The validator rejects malformed, repeated and placeholder values. |
| `CORS_ALLOWED_ORIGINS` | JSON array of exact HTTPS browser origins such as `["https://console.example.com"]`. No paths, wildcard or trailing slash. |
| `PII_SPACY_MODEL` | `en_core_web_sm` |
| `MCP_UPSTREAM` and `MCP_ALLOWLIST` | Exact origin and JSON array containing that origin. Public origins require HTTPS. |
| `ALLOW_PRIVATE_UPSTREAMS` | Defaults to false. The supplied deployments explicitly opt in for their private sandbox. Keep the allowlist limited to that one service. |

In public-only mode the MCP transport checks the resolved IP and connects to the checked address. Private mode disables that address restriction. Limit egress separately. OpenAI and Anthropic use their own fixed origins and public-address checks. Configure provider credentials via the authenticated vault, never through the frontend build.

Optional [external audit anchoring](RUNBOOK.md#publish-audit-checkpoints) is disabled by default. Use a persistent off-database volume or a separately protected object store. Container-local files disappear on replacement.

Before exposing the service, review [metrics and tracing](RUNBOOK.md#configure-metrics-and-tracing) and [SIEM egress](RUNBOOK.md#operate-siem-webhooks). Configure a dedicated scraper token or leave metrics disabled in production. Complete the [release checks](RELEASE.md) against the deployed revision.

### Apply migrations before routing traffic

Use a protected maintenance process with the repository checkout and locked gateway dependencies. Supply the complete production settings there, with the direct owner endpoint for `DATABASE_ADMIN_URL`. Confirm both endpoints refer to the intended production database. The gateway runtime image does not include the migration tree.

```sh
uv run --directory gateway --locked alembic upgrade head
uv run --directory gateway --locked alembic current
```

Confirm `0008_vault_keys (head)` at this revision and the eight [forced RLS checks](RUNBOOK.md#configure-and-start-natively). Remove owner access from the runtime environment. The demo seed CLI is development-only. Provision tenant identities and policies through a reviewed administrative process before testing authenticated requests. There is no built-in production bootstrap account.

## Path A — hosted demo

### Free web compute option

1. Create one Render Docker **web service** with the repository root as context and [deploy/demo.Dockerfile](../deploy/demo.Dockerfile) as Dockerfile. Select free compute, set `PORT=8000` and use `/healthz` as the health check. Do not apply the two-service Blueprint for this option.
2. Supply both database variables, Redis URI, both keys and the console's CORS array as runtime settings. The demo image sets the remaining defaults and runs the sandbox on `127.0.0.1:8001` with a minimal environment. Only the gateway listens on `0.0.0.0:8000`.
3. Deploy the console below. Test a sanitized tool invocation after warmup. Free services can sleep or exceed memory limits when spaCy loads. A successful liveness check alone cannot establish that inference fits. Both processes share a container and a user. Use synthetic workloads only.

### Separate private sandbox

Review [render.yaml](../render.yaml) in Render's Blueprint preview. Confirm the paid private service and free gateway share a workspace and region. Enter all `sync: false` values from the runtime table. The [Blueprint](https://render.com/docs/blueprint-spec) injects the sandbox's private `hostport`. The gateway launch command sets the upstream and matching single-entry allowlist from that address. Keep the sandbox private. Check [private networking](https://render.com/docs/private-network) if tool calls fail.

### Console hosting

- **Vercel** — select Next.js, root `web/` and Node.js 24. Enable [files outside the root directory](https://vercel.com/docs/deployments/configure-a-build) so the dashboard can read [the scorecard](../evals/reports/latest_scorecard.md) at build time. Set `NEXT_PUBLIC_GATEWAY_URL` to the HTTPS gateway origin before building.
- **Render** — use a Node web service from the repository root, Node.js 24, build `cd web && npm ci && npm run build && cp -R .next/static .next/standalone/.next/static` and start `cd web && node .next/standalone/server.js`. Set `HOSTNAME=0.0.0.0` and the public gateway URL before building.
- **Docker on a Linux host** — [web/Dockerfile](../web/Dockerfile) uses the repository root context, copies standalone assets and accepts `NEXT_PUBLIC_GATEWAY_URL` as a build argument. The VM path uses `/api`.

Set the exact final console origin in gateway CORS and restart it. Rebuild the console when its public gateway address changes. Never put API keys in `NEXT_PUBLIC_*`.

## Path B — single Linux VM

1. Point the public domain at the VM. Allow inbound TCP 80 and 443, restrict operator access, and deny direct ingress to application ports. Verify any AAAA record reaches this host. [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https) needs working DNS, reachable challenge ports and persistent certificate storage.
2. On the VM create a private mode-0600 file outside the repository, such as `/etc/cordonplane/gateway.env`. Include only the two restricted database variables, Redis URI, vault key settings, signing secret and reviewed production overrides. Compose sets CORS, the sandbox allowlist, `prod:` prefix and model. Keep the file readable only by the deployment operator.
3. From the repository root on the **remote Linux VM**, substitute your hostname and file path. Keep the same exports for future changes. Avoid printing expanded Compose configuration.

```sh
export DOMAIN=console.example.com
export GATEWAY_ENV_FILE=/etc/cordonplane/gateway.env
docker compose -f deploy/docker-compose.prod.yml config -q
docker compose -f deploy/docker-compose.prod.yml up --build --detach --wait
docker compose -f deploy/docker-compose.prod.yml ps
```

4. [Caddy](../deploy/Caddyfile) strips `/api` before forwarding to `gateway:8000` and streams responses without proxy buffering. Other paths go to `web:3000`. The sandbox has no published port. Preserve the Caddy volumes across releases. This layout has a single host failure domain.

## Post-deploy smoke checks

Run the [native CLI](../scripts/smoke_deploy.py) from the repository root with existing gateway dependencies. For Render, use the bare HTTPS gateway origin. For Caddy include `/api`.

```sh
uv run --directory gateway --locked python ../scripts/smoke_deploy.py --gateway-url https://console.example.com/api --web-url https://console.example.com --timeout 20
```

The CLI checks liveness and readiness for HTTP 200, unauthenticated policy access for 401 or 403, gateway security headers, HSTS over HTTPS and no-store on API routes. The web check expects a direct 200. Use final URLs, because redirects are disabled.

Run first with `CORDON_ADMIN_KEY` unset. For authenticated checks, inject a tenant Admin key into that variable through a secret manager, repeat the command and clear the variable. The optional `--admin-key` argument can appear in shell history or process listings. Admin checks require HTTPS. Only the two authenticated gateway requests receive the key. The CLI expects a policy list and `status=valid` from audit verification. It also fails when `verified` is present and false. Confirm the intended `anchor_status` separately. It never prints response bodies or keys.

Exit 0 means all requested checks passed, 1 means probe failures and 2 means invalid inputs. A 503 from readiness warrants checking PostgreSQL and Redis reachability. An invalid audit result requires the [incident procedure](RUNBOOK.md#respond-to-a-verification-alert). On a bad rollout, stop routing new requests, preserve evidence and restore the previous compatible image and configuration. Never downgrade the vault migration as a routine rollback because it drops stored credentials.
