# Deployment checks

Run from the repository root with the gateway Python 3.12 environment and its locked HTTPX dependency. Keep using [smoke_deploy.py](../smoke_deploy.py) for basic web, readiness and gateway checks. The authenticated checks use existing credentials. They never provision keys, run migrations or read local recovery files.

## Offline tests

```powershell
$python = ".\gateway\.venv\Scripts\python.exe"
& $python -B -m unittest scripts.deployment.test_checks
```

## Readiness soak (BIZ-02)

Run a finite, read-only check against a gateway you control. No credentials are needed.
Never run automated soak loops to artificially keep the Render Free demo awake.

```powershell
& .\gateway\.venv\Scripts\python.exe -B -m scripts.deployment.readiness_soak --gateway-url http://localhost:8000 --include-healthz --json-out "$env:TEMP\readiness.json"
```

Supply an HTTP(S) `--gateway-url` without credentials, query or fragment. Defaults are
`--samples 12`, `--interval-seconds 5` between rounds, `--timeout 10` seconds for HTTPX
and `--max-failures 0`. Optional `--include-healthz` checks liveness before each
readiness request and reports it separately. Only HTTP 200 counts as success.

Stdout groups outcomes by HTTP code or exception type and reports nearest-rank
p50, p95 and maximum milliseconds across all attempts per endpoint. Optional
`--json-out` writes that summary plus UTC samples and allowlisted database/Redis
states. Exit 0 means readiness failures are within the limit, 1 means the limit
was exceeded or the report could not be written, and 2 means invalid arguments.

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
