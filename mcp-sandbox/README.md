# CordonPlane MCP sandbox

Run a local tool target for gateway policy, redaction and approval tests.
All records are synthetic. SQL uses a fixed fixture and webhooks stay in memory.
The server needs no credentials, database, Redis or external service.

## Run in PowerShell

From the repository root, use the existing gateway Python 3.12 development
environment. For a fresh checkout, provision it once with
`uv sync --directory gateway --locked --group dev` (requires cached packages
or network access). The commands below run offline.

```powershell
Set-Location .\mcp-sandbox
$python = '..\gateway\.venv\Scripts\python.exe'
& $python -m uvicorn server:app --host 127.0.0.1 --port 8000
```

Point a Streamable HTTP MCP client at `http://127.0.0.1:8000/mcp` for
`tools/list` and `tools/call`. For direct HTTP calls, open
[FastAPI docs](http://127.0.0.1:8000/docs) or POST JSON to these routes.

| Route | Example body | Result |
| --- | --- | --- |
| `/tools/get_customer_profile` | `{"customer_id":"demo-001"}` | Requested ID with synthetic email, phone and SSN |
| `/tools/run_readonly_sql` | `{"query":"SELECT * FROM customers"}` | One synthetic customer in `rows`. Other statements return HTTP 422. |
| `/tools/send_external_webhook` | `{"url":"https://example.invalid/hook","payload":{"event":"demo"}}` | `{"simulated":true,"delivered":false}` |

## Test offline

Stop the server with Ctrl+C and run these commands in the same shell.
Tests call the app in process and block DNS lookups and socket connections
during tool calls.

```powershell
& $python -m pytest -p no:asyncio -q
& $python -m ruff check .
```
