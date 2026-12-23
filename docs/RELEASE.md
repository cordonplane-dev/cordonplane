# CordonPlane v1.1.0 release checklist

Use the same reviewed commit for CI evidence, deployment, smoke checks and the annotated tag. Stop if the candidate changes or a check fails.

## Before tagging

- [ ] Merge through a reviewed PR. Record the full merge SHA on protected `main`. Confirm [gateway](../.github/workflows/ci.yml), [web](../.github/workflows/web-ci.yml), [Docker](../.github/workflows/docker-ci.yml), [security](../.github/workflows/security-ci.yml) and [Terraform](../.github/workflows/terraform-ci.yml) workflows are green for the candidate. Inspect all three security jobs. A skipped build provides no image evidence.
- [ ] Verify package and lockfile versions, the [API contract](contracts/gateway-v1.yaml), [changelog](../CHANGELOG.md) and [benchmark limitations](../README.md#measured-results). Finalize the 1.1.0 changelog heading with the actual release date through review before tagging. Repeat checks on the final commit.
- [ ] Rehearse rollback and verify backups. Apply [migrations](RUNBOOK.md#migrate-isolated-branches) through `0008_vault_keys` with the owner connection. Verify forced RLS and restricted runtime access.
- [ ] Confirm independent production credentials, rotation dates and revocation of exposed keys. Preserve matching HMAC and master key versions for existing history and envelopes. Follow [rotation guidance](RUNBOOK.md#rotate-secrets) before replacing either.
- [ ] Deploy the candidate using the [deployment guide](DEPLOYMENT.md). Check external checkpoint access, SIEM receiver readiness and metrics access controls for the enabled integrations.
- [ ] Verify OIDC role boundaries, check the vault rotation dry run and review a [policy plan](GITOPS.md). Confirm [Terraform CI](../.github/workflows/terraform-ci.yml) passed for the exact blueprint revision. It checks formatting, initialization and validation only. Use the candidate SHA as `repo_ref` for any separately approved pre-tag deployment.
- [ ] Keep canary routing, SAML/SCIM, multi-region HA and commercial billing out of shipped release claims.

## Verify the live deployment

- [ ] Set `GATEWAY_URL` and `WEB_URL` in the operator shell to the final HTTPS addresses. Include `/api` on the gateway address for the Caddy layout. Start with `CORDON_ADMIN_KEY` unset. Run from the repository root in PowerShell.

```powershell
uv run --directory gateway --locked python ../scripts/smoke_deploy.py --gateway-url $env:GATEWAY_URL --web-url $env:WEB_URL --timeout 20
```

- [ ] Repeat with a tenant admin key injected privately as `CORDON_ADMIN_KEY`. Clear it afterward. Require exit code 0 for both runs. Record the revision, UTC time and result without secrets. Confirm the expected anchor status separately. The [smoke CLI](../scripts/smoke_deploy.py) does not exercise paid model calls or send SIEM events.

## Tag and publish

- [ ] Fetch tags, verify the working tree is clean and compare the two SHAs below with the tested SHA. Stop if either differs or if the tag already exists.

```sh
git fetch origin --prune --tags
git status --short
git rev-parse main origin/main
git tag --list v1.1.0
```

- [ ] From the verified checkout create and push only the annotated tag. Never move an existing release tag.

```sh
git tag -a v1.1.0 main -m "CordonPlane v1.1.0"
git push origin refs/tags/v1.1.0
```

- [ ] Publish a [GitHub Release](https://github.com/cordonplane-dev/cordonplane/releases/new) against the existing tag. Include upgrade steps, links to the [scorecard](../evals/reports/latest_scorecard.md) and [load report](../evals/reports/load_report.md), the remaining NLP latency and best-effort SIEM limitations, and rollback instructions. Verify the published tag target and monitor errors after rollout.
