import asyncio
import ipaddress
import socket

import httpx


async def public_address(host: str, port: int) -> str:
    try:
        async with asyncio.timeout(5):
            records = await asyncio.get_running_loop().getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            )
    except OSError as exc:
        raise httpx.ConnectError("upstream resolution failed") from exc
    if not records:
        raise httpx.ConnectError("No upstream address")
    for record in records:
        ip = ipaddress.ip_address(str(record[4][0]))
        if (
            not ip.is_global
            or ip.is_multicast
            or str(ip) == "168.63.129.16"
            or isinstance(ip, ipaddress.IPv6Address)
            and (
                ip.ipv4_mapped
                or ip.sixtofour
                or ip.teredo
                or ip in ipaddress.ip_network("64:ff9b::/96")
            )
        ):
            raise ValueError("Non-public upstream address")
    return str(records[0][4][0])


class PublicAddressTransport(httpx.AsyncHTTPTransport):
    """Pin the checked address while retaining the configured TLS hostname."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        ip = await public_address(host, request.url.port or 443)
        request.extensions["sni_hostname"] = host
        request.url = request.url.copy_with(host=str(ip))
        return await super().handle_async_request(request)
