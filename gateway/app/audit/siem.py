"""Best-effort post-commit notifications. No payloads or free-form actor/tool fields."""

import asyncio
import hmac
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Literal
from uuid import UUID

import httpx
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.hash_chain import canonical_json
from app.core.db import tenant_session
from app.core.public_http import PublicAddressTransport, public_address
from app.llm.vault import unseal_bound


class ExportEvent(BaseModel):
    id: UUID
    tenant_id: UUID
    seq: int
    created_at: datetime
    decision: Literal[
        "allow", "deny", "hitl_hold", "hitl_approve", "hitl_reject", "upstream_error"
    ]
    payload_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    event_hash: str = Field(pattern="^[a-f0-9]{64}$")
    prev_hash: str = Field(pattern="^[a-f0-9]{64}$")


class Delivery(BaseModel):
    status: Literal["delivered", "failed", "timeout"]
    http_code: int | None


def binding(tenant: UUID, identity: UUID) -> bytes:
    return b"cordonplane/siem/v1/" + tenant.bytes + identity.bytes


def endpoint(value: str) -> httpx.URL:
    if (
        not value.startswith("https://")
        or any(c in value for c in "@?#\\%")
        or not value.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in value)
    ):
        raise ValueError("Invalid endpoint")
    url = httpx.URL(value)
    if (
        not url.host
        or url.userinfo
        or url.scheme != "https"
        or url.port == 0
        or url.host.rstrip(".").lower()
        in {"localhost", "metadata.google.internal", "metadata"}
    ):
        raise ValueError("Invalid endpoint")
    return url


async def validate_endpoint(value: str) -> None:
    url = endpoint(value)
    await public_address(url.host, url.port or 443)


async def send(tenant: UUID, sink: dict[str, object], body: bytes) -> Delivery:
    identity = UUID(str(sink["id"]))
    code = None
    status: Literal["failed", "timeout", "delivered"] = "failed"
    try:
        url = endpoint(str(sink["endpoint_url"]))
        encrypted = sink["encrypted_signing_secret"]
        if not isinstance(encrypted, bytes):
            raise TypeError
        key = (
            unseal_bound(binding(tenant, identity), encrypted)
            .get_secret_value()
            .encode()
        )
        # TLS trust store initialization can involve synchronous disk I/O.
        transport = await asyncio.to_thread(PublicAddressTransport, trust_env=False)
        async with transport:
            for attempt in range(3):
                if attempt:
                    await asyncio.sleep(0.1 * attempt)
                ts = str(int(time.time()))
                signature = hmac.digest(key, ts.encode() + b"." + body, "sha256").hex()
                request = httpx.Request(
                    "POST",
                    url,
                    content=body,
                    headers={
                        "Content-Type": "application/json",
                        "X-CordonPlane-Timestamp": ts,
                        "X-CordonPlane-Signature": "sha256=" + signature,
                    },
                )
                code = None
                status = "failed"
                try:
                    # Direct transport pins DNS, never follows redirects or logs request URLs.
                    async with asyncio.timeout(2):
                        response = await transport.handle_async_request(request)
                        code = response.status_code
                        await response.aclose()
                    if 200 <= code < 300:
                        status = "delivered"
                        break
                    if code < 500 and code not in (408, 429):
                        break
                except (TimeoutError, httpx.TimeoutException):
                    status = "timeout"
                except httpx.TransportError:
                    continue
    except Exception:  # noqa: BLE001 - Never expose transport, endpoint or key details.
        status = "failed"
    async with tenant_session(tenant) as session:
        await session.execute(
            text("""
          UPDATE tenant_siem_sinks SET last_delivery_status=:status,last_delivery_at=CURRENT_TIMESTAMP
          WHERE tenant_id=:tenant AND id=:id AND updated_at=:version
        """),
            {
                "tenant": tenant,
                "id": identity,
                "status": status,
                "version": sink["updated_at"],
            },
        )
    return Delivery(status=status, http_code=code)


Job = tuple[UUID, dict[str, object]]
_queue: asyncio.Queue[Job] | None = None
_log = logging.getLogger(__name__)


def schedule(session: AsyncSession, tenant: UUID, event: dict[str, object]) -> None:
    queue = _queue
    if queue is None:
        return

    def enqueue() -> None:
        try:
            queue.put_nowait((tenant, event))
        except asyncio.QueueFull:
            _log.warning("SIEM queue full, notification dropped")

    session.info.setdefault("after_commit", []).append(enqueue)


async def worker(queue: asyncio.Queue[Job]) -> None:
    while True:
        tenant, event = await queue.get()
        try:
            body = canonical_json(ExportEvent.model_validate(event).model_dump())
            async with tenant_session(tenant) as session:
                rows = await session.execute(
                    text("""
                  SELECT id,endpoint_url,encrypted_signing_secret,updated_at
                  FROM tenant_siem_sinks WHERE tenant_id=:tenant AND is_active
                """),
                    {"tenant": tenant},
                )
                sinks = [dict(r) for r in rows.mappings()]
            for sink in sinks:
                await send(tenant, sink, body)
        except Exception:  # noqa: BLE001 - One failed job cannot stop future deliveries.
            _log.warning("SIEM delivery job failed")
        finally:
            queue.task_done()


@asynccontextmanager
async def dispatching() -> AsyncIterator[asyncio.Queue[Job]]:
    global _queue
    queue: asyncio.Queue[Job] = asyncio.Queue(maxsize=512)
    _queue = queue
    workers = [asyncio.create_task(worker(queue)) for _ in range(2)]
    try:
        yield queue
    finally:
        _queue = None
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
