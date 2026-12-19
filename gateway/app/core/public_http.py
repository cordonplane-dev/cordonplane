import asyncio
import ipaddress
import socket

import httpx


class PublicAddressTransport(httpx.AsyncHTTPTransport):
    """Pin the checked address while retaining the configured TLS hostname."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        try:
            async with asyncio.timeout(5):
                records = await asyncio.get_running_loop().getaddrinfo(
                    host, request.url.port or 443, type=socket.SOCK_STREAM
                )
        except OSError as exc:
            raise httpx.ConnectError("upstream resolution failed") from exc
        if not records:
            raise httpx.ConnectError("No upstream address")
        ip = ipaddress.ip_address(str(records[0][4][0]))
        if not ip.is_global or ip.is_multicast:
            raise ValueError("Non-public upstream address")
        request.extensions["sni_hostname"] = host
        request.url = request.url.copy_with(host=str(ip))
        return await super().handle_async_request(request)
