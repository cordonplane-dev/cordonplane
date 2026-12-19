"""Direct TLS connections to approved public addresses and sanitized SSE relay."""

import asyncio
import ipaddress
import json
import socket
from collections.abc import AsyncIterator

import anyio
import httpx
from fastapi.responses import StreamingResponse
from pydantic import SecretStr
from starlette.types import Receive, Scope, Send

from app.core.telemetry import upstream_wait
from app.llm.billing import Meter
from app.llm.vault import ORIGINS


class PublicTransport(httpx.AsyncHTTPTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if (
            request.url.scheme != "https"
            or f"https://{host}" not in ORIGINS.values()
            or request.url.port
        ):
            raise ValueError("Unexpected origin")
        async with asyncio.timeout(5):
            records = await asyncio.get_running_loop().getaddrinfo(
                host, 443, type=socket.SOCK_STREAM
            )
        ip = ipaddress.ip_address(str(records[0][4][0]))
        if not ip.is_global or ip.is_multicast:
            raise ValueError("Non-public address")
        # Pin the validated address without changing HTTP Host or TLS verification.
        request.extensions["sni_hostname"] = host
        request.url = request.url.copy_with(host=str(ip))
        return await super().handle_async_request(request)


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=PublicTransport(trust_env=False),
        timeout=httpx.Timeout(60, connect=5, write=15, pool=5),
        trust_env=False,
        follow_redirects=False,
    )


class Relay(StreamingResponse):
    def __init__(
        self,
        upstream: httpx.Response,
        connection: httpx.AsyncClient,
        meter: Meter,
        key: SecretStr,
    ):
        self.upstream = upstream
        self.connection = connection
        self.meter = meter
        self.key = key
        self.complete = False
        super().__init__(
            self.events(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    async def events(self) -> AsyncIterator[bytes]:
        # Buffer only a single SSE event, including multi-line data.
        pending = bytearray()
        try:
            chunks = self.upstream.aiter_bytes()
            while True:
                with upstream_wait():
                    chunk = await anext(chunks, None)
                if chunk is None:
                    break
                pending.extend(chunk)
                while True:
                    end = pending.find(b"\n\n")
                    crlf = pending.find(b"\r\n\r\n")
                    size = 2
                    if crlf >= 0 and (end < 0 or crlf < end):
                        end, size = crlf, 4
                    if end < 0:
                        if len(pending) > 1_048_576:
                            raise ValueError
                        break
                    if end > 1_048_576:
                        raise ValueError
                    frame = bytes(pending[: end + size])
                    del pending[: end + size]
                    self.meter.received += len(frame)
                    if self.key.get_secret_value().encode() in frame:
                        raise ValueError
                    data = b"\n".join(
                        line[5:].lstrip()
                        for line in frame.splitlines()
                        if line.startswith(b"data:")
                    )
                    terminal = False
                    if data == b"[DONE]":
                        terminal = self.meter.provider == "openai"
                    elif data:
                        parsed = json.loads(data)
                        if (
                            not isinstance(parsed, dict)
                            or self.key.get_secret_value() in json.dumps(parsed)
                            or "error" in parsed
                            or parsed.get("type") == "error"
                        ):
                            raise ValueError
                        self.meter.observe(parsed)
                        terminal = (
                            self.meter.provider == "anthropic"
                            and parsed.get("type") == "message_stop"
                        )
                    yield frame
                    if terminal:
                        self.complete = True
                        return
        except Exception:  # noqa: BLE001 - never propagate raw provider errors over SSE.
            self.complete = False
        yield b'event: error\ndata: {"error":"Upstream stream interrupted"}\n\n'

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # Own cleanup even when the downstream closes before the first body chunk.
        try:
            await super().__call__(scope, receive, send)
        finally:
            with anyio.CancelScope(shield=True):
                try:
                    await self.upstream.aclose()
                finally:
                    try:
                        await self.connection.aclose()
                    finally:
                        await self.meter.finish(
                            "allow" if self.complete else "upstream_error",
                            "completed" if self.complete else "interrupted",
                        )
