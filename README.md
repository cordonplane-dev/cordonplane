# CordonPlane

Day 1 development workspace for the AI agent and MCP security gateway. The gateway environment and bootstrap test live in `gateway/`. The `web/`, `mcp-sandbox/`, and `evals/` directories are reserved for the later development tracks.

## Co-creators

- **Laxmiranjan Sahu** ([@laxmi2577](https://github.com/laxmi2577)) — Track A: Gateway Core, Policy Engine, Security & CI
- **Santosh Kumar Paital** ([@SANTOSHPAITAL](https://github.com/SANTOSHPAITAL)) — Track B: PII/HITL, MCP Sandbox, Evals & Admin Console

## Pull request workflow

1. Start from a clean `main`, run `git pull --ff-only origin main`, and create a feature branch.
2. Commit on the feature branch, run the gateway checks below, and push the branch to `origin`.
3. Open a pull request against `main` in [cordonplane-dev/cordonplane](https://github.com/cordonplane-dev/cordonplane). Request review from the code owner for the paths you changed.
4. Merge through the pull request after review and a passing `gateway-ci` check. Direct pushes to `main` are prohibited.

## Verify the backend on Windows

From the repository root, run in PowerShell:

```powershell
Set-Location gateway
uv sync --locked --group dev
uv run --locked ruff check .
uv run --locked mypy app
uv run --locked pytest -q
```

The bootstrap test imports the MCP SDK, detects an email address with Presidio and the small English spaCy model, and checks the redacted text. It runs locally without Neon or Redis.

## Configure cloud development

On another machine, copy `.env.example` to `.env` in the repository root. Generate independent 32-byte, URL-safe base64 values for the encryption and signing keys. Use private Neon and Upstash connection strings. Track A uses Neon branch `dev-a` and Redis prefix `deva:`. Track B uses `dev-b` and `devb:`. Use the restricted `cordon_app` role for application traffic and the owner connection for migrations.
