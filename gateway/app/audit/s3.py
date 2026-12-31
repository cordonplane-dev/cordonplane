"""Path-style S3 storage with SigV4 and immutable, sequence-addressed keys."""

import asyncio
import base64
import hashlib
import re
from datetime import UTC, datetime, timedelta
from io import StringIO
from urllib.parse import quote
from uuid import UUID
from xml.etree import ElementTree

import httpx
from defusedxml import ElementTree as safe_xml  # type: ignore[import-untyped]
from defusedxml.common import DefusedXmlException  # type: ignore[import-untyped]

from app.audit.anchors import (
    AnchorMismatch,
    AnchorSink,
    Checkpoint,
    SinkUnavailable,
    prefix,
)
from app.core.aws import sign
from app.core.config import Settings
from app.core.public_http import PublicAddressTransport


def parse_listing(data: bytes) -> ElementTree.Element:
    """Allow only bounded UTF-8 XML without DTDs or entity declarations."""
    xml = data.decode("utf-8")
    if "<!" in xml or "\0" in xml:
        raise SinkUnavailable
    # A max-keys=1 listing needs only a shallow result, contents and key.
    depth = count = 0
    root = None
    for kind, node in safe_xml.iterparse(
        StringIO(xml),
        events=("start", "end"),
        forbid_dtd=True,
        forbid_entities=True,
        forbid_external=True,
    ):
        if kind == "start":
            if root is None:
                root = node
            count += 1
            depth += 1
            if depth > 16 or count > 256:
                raise SinkUnavailable
        else:
            depth -= 1
    if root is None or depth:
        raise SinkUnavailable
    return root


class S3Sink(AnchorSink):
    def __init__(
        self, settings: Settings, *, transport: httpx.MockTransport | None = None
    ):
        super().__init__(settings)
        self.transport = transport

    def _headers(
        self, method: str, url: httpx.URL, body: bytes, now: datetime
    ) -> dict[str, str]:
        cfg = self.settings

        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        region = cfg.audit_anchor_s3_region
        digest = hashlib.sha256(body)
        headers = {
            "host": url.netloc.decode(),
            "x-amz-date": stamp,
            "x-amz-content-sha256": digest.hexdigest(),
        }
        if method == "PUT":
            headers["if-none-match"] = "*"
            headers["content-type"] = "application/json"
            if cfg.audit_anchor_s3_lock_mode != "none":
                until = now + timedelta(days=cfg.audit_anchor_s3_retention_days)
                headers.update(
                    {
                        "x-amz-object-lock-mode": cfg.audit_anchor_s3_lock_mode,
                        "x-amz-object-lock-retain-until-date": until.strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                        "x-amz-sdk-checksum-algorithm": "SHA256",
                        "x-amz-checksum-sha256": base64.b64encode(
                            digest.digest()
                        ).decode(),
                    }
                )
        return sign(
            method,
            url,
            body,
            headers,
            region,
            "s3",
            cfg.audit_anchor_s3_access_key_id.get_secret_value(),
            cfg.audit_anchor_s3_secret_access_key.get_secret_value(),
        )

    async def _request(self, method: str, suffix: str, body: bytes = b"") -> bytes:
        cfg = self.settings
        try:
            url = httpx.URL(
                f"{cfg.audit_anchor_s3_endpoint}/{cfg.audit_anchor_s3_bucket}{suffix}"
            )
            headers = self._headers(method, url, body, datetime.now(UTC))
            async with asyncio.timeout(12):
                transport: httpx.AsyncBaseTransport | None = self.transport
                if transport is None:
                    transport = await asyncio.to_thread(
                        PublicAddressTransport, trust_env=False
                    )
                async with (
                    httpx.AsyncClient(
                        transport=transport,
                        trust_env=False,
                        follow_redirects=False,
                        timeout=8,
                    ) as client,
                    client.stream(
                        method,
                        url,
                        headers={**headers, "accept-encoding": "identity"},
                        content=body,
                    ) as response,
                ):
                    if method == "PUT" and response.status_code == 412:
                        return b""
                    response.raise_for_status()
                    result = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(result) + len(chunk) > 65536:
                            raise SinkUnavailable
                        result.extend(chunk)
                    return bytes(result)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError) as exc:
            raise SinkUnavailable from exc

    async def publish(self, item: Checkpoint) -> Checkpoint:
        await self._request("PUT", "/" + item.ref, item.encoded())
        return self.decode(
            item.tenant_id, item.ref, await self._request("GET", "/" + item.ref)
        )

    async def read_latest_checkpoint(self, tenant_id: UUID) -> Checkpoint | None:
        folder = prefix(tenant_id)
        data = await self._request(
            "GET", "?list-type=2&max-keys=1&prefix=" + quote(folder, safe="")
        )
        try:
            root = parse_listing(data)
            if root.tag.split("}")[-1] != "ListBucketResult":
                raise SinkUnavailable
            keys = root.findall("{*}Contents/{*}Key")
            if not keys:
                if (
                    root.findtext("{*}KeyCount") != "0"
                    or root.findtext("{*}IsTruncated") == "true"
                ):
                    raise SinkUnavailable
                return None
            ref = keys[0].text or ""
            if len(keys) != 1 or not re.fullmatch(
                re.escape(folder) + r"[0-9]{19}\.json", ref
            ):
                raise AnchorMismatch
            return self.decode(tenant_id, ref, await self._request("GET", "/" + ref))
        except (DefusedXmlException, ElementTree.ParseError, UnicodeError) as exc:
            raise SinkUnavailable from exc
