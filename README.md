# CordonPlane

Day 1 development workspace for the AI agent and MCP security gateway. The gateway environment and bootstrap test live in `gateway/`. The `web/`, `mcp-sandbox/`, and `evals/` directories are reserved for the later development tracks.

## Verify the backend on Windows

From the repository root, run in PowerShell:

```powershell
Set-Location gateway
uv sync --locked
uv run --locked ruff check .
uv run --locked mypy app
uv run --locked pytest -q
```

The bootstrap test imports the MCP SDK, detects an email address with Presidio and the small English spaCy model, and checks the redacted text. It runs locally without Neon or Redis.

## Configure cloud development

On another machine, copy `.env.example` to `.env` in the repository root. Generate independent 32-byte, URL-safe base64 values for the encryption and signing keys. Use private Neon and Upstash connection strings. Track A uses Neon branch `dev-a` and Redis prefix `deva:`. Track B uses `dev-b` and `devb:`. Use the restricted `cordon_app` role for application traffic and the owner connection for migrations.
