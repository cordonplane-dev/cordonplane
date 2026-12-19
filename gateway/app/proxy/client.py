from functools import partial

import httpx
from pydantic import JsonValue, TypeAdapter

from app.core.config import get_settings
from app.core.public_http import PublicAddressTransport as PublicMCPTransport
from app.core.telemetry import upstream_wait

TOOLS = frozenset({"get_customer_profile", "run_readonly_sql", "send_external_webhook"})
OUTPUT = TypeAdapter(JsonValue, config={"allow_inf_nan": False})


def tool_url(tool: str) -> str:
    settings = get_settings()
    origin = settings.mcp_upstream
    if tool not in TOOLS or origin not in settings.mcp_allowlist:
        raise ValueError("Disallowed upstream")
    url = httpx.URL(origin)
    if (
        url.scheme not in {"http", "https"}
        or not url.host
        or url.userinfo
        or url.path != "/"
        or url.query
        or url.fragment
    ):
        raise ValueError("Invalid upstream origin")
    return f"{origin.rstrip('/')}/tools/{tool}"


async def invoke(url: str, arguments: dict[str, JsonValue]) -> JsonValue:
    settings = get_settings()
    public_only = settings.production and not settings.allow_private_upstreams
    factory = partial(
        httpx.AsyncClient,
        timeout=httpx.Timeout(10, connect=3),
        trust_env=False,
        follow_redirects=False,
    )
    async with (
        factory(transport=PublicMCPTransport(trust_env=False))
        if public_only
        else factory()
    ) as client:
        with upstream_wait():
            response = await client.post(url, json=arguments)
        response.raise_for_status()
        return OUTPUT.validate_json(response.content)
