# CordonPlane client examples

Each script runs on its own with Python 3.12 and HTTPX. From the repository root,
use the [gateway environment](../README.md#native-quickstart) to preview requests.
These commands require no running services, credentials or provider spend.

```powershell
uv run --directory gateway --locked python ../examples/openai_proxy_example.py --dry-run --stream
uv run --directory gateway --locked python ../examples/anthropic_proxy_example.py --dry-run
uv run --directory gateway --locked python ../examples/mcp_tool_example.py --dry-run
```

## Send a request

Set `CORDONPLANE_URL` to your trusted gateway base URL (native default
`http://127.0.0.1:8001`). Use HTTPS outside loopback. Supply
`CORDONPLANE_AGENT_KEY` through your shell's secret manager. Use a tenant
agent credential. Admin and provider keys belong outside these scripts.

- For MCP, start the sandbox and set `CORDONPLANE_TENANT_ID` to the UUID
  printed by the demo seed. The offline example UUID is only for preview.
  The default actor is `demo` with role `reader`. Override them with
  `--actor-id` and `--actor-role` to match the key. The script prints
  decision, redaction and audit metadata and omits the profile itself.
- For either LLM, configure the tenant's provider credential and an allow
  policy first. Select an available model with `--model`. Use `--stream`
  to print the server-sent event stream, or omit it for JSON.

Remove `--dry-run` only when ready to send the request. Live LLM calls
can incur provider charges. Only synthetic inputs are included here.
