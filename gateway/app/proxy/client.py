import asyncio
import ipaddress
import socket
from functools import partial

import httpx
from pydantic import JsonValue, TypeAdapter

from app.core.config import get_settings

TOOLS = frozenset({"get_customer_profile", "run_readonly_sql", "send_external_webhook"})
OUTPUT = TypeAdapter(JsonValue, config={"allow_inf_nan": False})


class PublicMCPTransport(httpx.AsyncHTTPTransport):
    """Pin the checked address while retaining the configured TLS hostname."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        try:
            async with asyncio.timeout(5):
                records = await asyncio.get_running_loop().getaddrinfo(
                    host, request.url.port or 443, type=socket.SOCK_STREAM
                )
        except OSError as exc:
            raise httpx.ConnectError("MCP resolution failed") from exc
        if not records:
            raise httpx.ConnectError("No MCP address")
        ip = ipaddress.ip_address(str(records[0][4][0]))
        if not ip.is_global or ip.is_multicast:
            raise ValueError("Non-public MCP address")
        request.extensions["sni_hostname"] = host
        request.url = request.url.copy_with(host=str(ip))
        return await super().handle_async_request(request)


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
        response = await client.post(url, json=arguments)
        response.raise_for_status()
        return OUTPUT.validate_json(response.content)
