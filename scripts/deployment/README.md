# Deployment checks

Run from the repository root with the gateway Python 3.12 environment and its locked HTTPX dependency. Keep using [smoke_deploy.py](../smoke_deploy.py) for basic web, readiness and gateway checks. These additional checks use existing credentials. They never provision keys, run migrations or read local recovery files.

## Offline tests

```powershell
$python = ".\gateway\.venv\Scripts\python.exe"
& $python -B -m unittest scripts.deployment.test_checks
```

## Hosted checks

Use a deployment you control. Verify the exact gateway hostname independently before entering any credential. Replace the example origins and tenant UUID. The console origin must match the configured CORS origin. Use separate credentials issued for your tenant. Keep secrets out of shell arguments, logs, screenshots and Git.

```powershell
$python = ".\gateway\.venv\Scripts\python.exe"
$env:GATEWAY_URL = "https://gateway.example.invalid"
$env:WEB_URL = "https://console.example.invalid"
$env:CORDON_TENANT_ID = "replace-with-tenant-uuid"
& $python -B -m scripts.deployment.verify_identity
& $python -B -m scripts.deployment.verify_metrics
```

Run one command at a time and stop on a nonzero exit. Identity requires the tenant admin API key. Metrics requires only the gateway origin and the deployment's metrics bearer token. It checks anonymous rejection, the authenticated request counter and the no-store directive. Input is hidden. A cold service may take time to respond.

## Optional synthetic reader exercise

Use an isolated, quiet demo tenant with a synthetic sandbox, an existing reader API key and exactly one enabled allow policy. Set the actor to match that key. The expression must match the following text exactly, replacing `demo-reader` with the actor ID.

```text
action_type == "mcp_invoke" && actor_role == "reader" && actor_id == "demo-reader" && environment == "test" && tool_name == "get_customer_profile" && size(arguments) == 1 && has(arguments.customer_id) && arguments.customer_id == "demo-001"
```

```powershell
$env:CORDON_READER_ACTOR = "demo-reader"
& $python -B -m scripts.deployment.verify_reader
```

Enter the admin key for the preflight, type `TEST READER` to confirm, then enter the reader key. This sends two synthetic requests, creates audit events and may update Redis counters. It expects default denial for demo-002 and an allowed, redacted profile for demo-001. It checks both event IDs in the latest 50 records and verifies the internal chain. An anchor status of `not_anchored` means external verification remains outstanding.

After a timeout or partial failure, inspect the audit log before retrying. A repeat run can add more audit events. Leave the existing credentials and policies intact.
