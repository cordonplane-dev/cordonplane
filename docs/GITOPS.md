# Sync tenant policies from Git

Use the [starter bundle](../examples/policies/starter-bundle.yaml) with the
[sync CLI](../scripts/policy_sync.py). Run these commands from the repository root.
Validation needs the locked gateway environment but no credentials or running service.

```sh
uv run --directory gateway python ../scripts/policy_sync.py validate examples/policies/starter-bundle.yaml
```

A file contains one `cordonplane.dev/v1` `PolicyBundle` with a `metadata.name`
slug and a nonempty `policies` list. A directory combines all nested YAML files.
Use lowercase letters, digits and single separating hyphens for names.
Policy names must be unique across the entire input and identify existing rules
by exact name within one tenant. Bundle names do not create namespaces.

Each rule requires a name, description, signed 32-bit integer priority, effect
(`allow` or `deny`), CEL expression and Boolean enabled flag. Use unquoted
`true` or `false` for the flag and quote a literal CEL expression such as
`"true"`. Comments and descriptions stay in Git. The CLI sends `expression`
as `cel_expression`. Unknown fields, duplicate keys, symlinks and YAML aliases are rejected.

The starter permits one reader query and denies every other SQL query.
It permits a reader webhook to a reserved demo URL so the gateway's
[HITL gate](../gateway/app/hitl/service.py) can hold the first call for approval.
A matching deny overrides an allow. Local compilation checks syntax and types,
not whether the combined live policies implement your intended access rules.

## Review drift and apply

Set `CORDONPLANE_URL` to a trusted HTTPS gateway origin (HTTP is allowed on
loopback). Inject exactly one of `CORDONPLANE_ADMIN_KEY` or
`CORDONPLANE_OIDC_TOKEN` through your secret manager. A viewer can plan.
Applying changes requires admin privileges.

```sh
uv run --directory gateway python ../scripts/policy_sync.py plan examples/policies --json
uv run --directory gateway python ../scripts/policy_sync.py apply examples/policies --fail-fast
uv run --directory gateway python ../scripts/policy_sync.py plan examples/policies
```

The JSON plan is an array of action and name pairs. A successful plan exits
zero even with drift. Look for actions other than `UNCHANGED`. Apply fetches
fresh state, writes in ascending priority and name order, then performs any
requested deletions. Each API mutation commits separately. Serialize writers.
After an error, fix the cause and rerun the plan. Successful writes remain
committed. By default independent writes continue, and a failure blocks further
deletes. Use `--fail-fast` to stop at the first failure.

**Pruning affects the entire tenant.** Without `--prune`, extra rules remain
untouched. A rename creates a new rule and leaves the old one in place.
Only use `plan examples/policies --prune` with a complete tenant inventory.
Review every DELETE, especially deny rules, before running `apply` with the
same directory and flag. Restore accidentally removed rules from version control.

## GitHub Actions

Copy the [workflow example](gitops-workflow-example.yml) into a customer
repository with this gateway and CLI. Configure the URL and admin key secrets
above and a current read-only `CORDONPLANE_VIEWER_TOKEN` for same-repository
PRs. Forks only validate. Protect main and workflow changes, restrict admin
credentials to trusted deployments, and refresh expiring tokens. The template
does not prune. It is inactive under `docs/`.
