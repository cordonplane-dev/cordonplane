"""Key wrapping only. No network requests on local reads or writes."""

import asyncio
import base64
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr

from app.core.aws import sign
from app.core.config import Settings
from app.core.public_http import PublicAddressTransport


@dataclass(frozen=True)
class Context:
    tenant_id: UUID
    resource_type: str
    resource_id: str

    def fields(self) -> dict[str, str]:
        return {
            "tenant_id": str(self.tenant_id),
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "format": "cordonplane/v2",
        }

    def aad(self) -> bytes:
        return json.dumps(self.fields(), sort_keys=True, separators=(",", ":")).encode()

    def legacy(self) -> bytes:
        if self.resource_type == "provider":
            return (
                b"cordonplane/provider/v1/"
                + self.tenant_id.bytes
                + self.resource_id.encode()
            )
        return (
            b"cordonplane/siem/v1/"
            + self.tenant_id.bytes
            + UUID(self.resource_id).bytes
        )


class KeyProvider(Protocol):
    @property
    def kek_id(self) -> str: ...
    @property
    def kek_version(self) -> str: ...
    async def wrap_dek(self, dek: bytes, context: Context) -> bytes: ...
    async def unwrap_dek(self, wrapped_dek: bytes, context: Context) -> bytes: ...


class LocalKey:
    kek_id = "local_env"

    def __init__(self, value: SecretStr):
        encoded = value.get_secret_value()
        try:
            key = base64.b64decode(
                encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
            )
            if len(key) != 32:
                raise ValueError
        except ValueError:
            raise ValueError("Invalid local vault key") from None
        self.kek_version = hashlib.sha256(key).hexdigest()[:32]
        self._cipher = AESGCM(key)

    async def wrap_dek(self, dek: bytes, context: Context) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._cipher.encrypt(nonce, dek, context.aad())

    async def unwrap_dek(self, wrapped_dek: bytes, context: Context) -> bytes:
        return self._cipher.decrypt(wrapped_dek[:12], wrapped_dek[12:], context.aad())

    def legacy_dek(self, value: bytes, context: Context) -> bytes:
        return self._cipher.decrypt(value[:12], value[12:60], context.legacy())


class KMSKey:
    def __init__(self, settings: Settings, key_id: str):
        self._settings = settings
        self.kek_id = key_id
        # KMS rotates material transparently. A different immutable key is a new target.
        self.kek_version = hashlib.sha256(key_id.encode()).hexdigest()[:32]

    async def wrap_dek(self, dek: bytes, context: Context) -> bytes:
        return await self._call("Encrypt", dek, context)

    async def unwrap_dek(self, wrapped_dek: bytes, context: Context) -> bytes:
        return await self._call("Decrypt", wrapped_dek, context)

    async def _call(self, operation: str, value: bytes, context: Context) -> bytes:
        cfg = self._settings
        source, target = (
            ("Plaintext", "CiphertextBlob")
            if operation == "Encrypt"
            else ("CiphertextBlob", "Plaintext")
        )
        try:
            suffix = (
                "amazonaws.com.cn"
                if cfg.aws_region.startswith("cn-")
                else "amazonaws.com"
            )
            url = httpx.URL(
                (cfg.aws_kms_endpoint or f"https://kms.{cfg.aws_region}.{suffix}") + "/"
            )
            if (
                url.scheme != "https"
                or url.userinfo
                or url.path != "/"
                or url.query
                or url.fragment
            ):
                raise ValueError
            body = json.dumps(
                {
                    "KeyId": self.kek_id,
                    "EncryptionContext": context.fields(),
                    source: base64.b64encode(value).decode(),
                }
            ).encode()
            headers = {
                "accept-encoding": "identity",
                "host": url.netloc.decode(),
                "content-type": "application/x-amz-json-1.1",
                "x-amz-target": "TrentService." + operation,
                "x-amz-date": datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ"),
            }
            if cfg.aws_session_token:
                headers["x-amz-security-token"] = (
                    cfg.aws_session_token.get_secret_value()
                )
            sign(
                "POST",
                url,
                body,
                headers,
                cfg.aws_region,
                "kms",
                cfg.aws_access_key_id.get_secret_value(),
                cfg.aws_secret_access_key.get_secret_value(),
            )
            transport = (
                httpx.AsyncHTTPTransport
                if cfg.aws_kms_endpoint and cfg.allow_private_upstreams
                else PublicAddressTransport
            )
            async with asyncio.timeout(8):
                client_transport = await asyncio.to_thread(transport, trust_env=False)
                async with (
                    httpx.AsyncClient(
                        transport=client_transport,
                        trust_env=False,
                        follow_redirects=False,
                    ) as client,
                    client.stream(
                        "POST", url, content=body, headers=headers
                    ) as response,
                ):
                    response.raise_for_status()
                    payload = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(payload) + len(chunk) > 65536:
                            raise ValueError
                        payload.extend(chunk)
            result = base64.b64decode(json.loads(payload)[target], validate=True)
            if not result or (operation == "Decrypt" and len(result) != 32):
                raise ValueError
            return result
        except Exception:  # noqa: BLE001 - discard untrusted KMS response and transport errors
            raise ValueError("KMS key operation failed") from None


def active(cfg: Settings) -> KeyProvider:
    if cfg.kms_provider == "aws_kms":
        return KMSKey(cfg, cfg.aws_kms_key_id)
    if cfg.kms_provider == "local_env":
        return LocalKey(cfg.master_encryption_key)
    raise ValueError("Unsupported vault backend")


def local_keys(cfg: Settings) -> list[LocalKey]:
    keys = cfg.previous_keys()
    if cfg.master_encryption_key:
        keys.insert(0, cfg.master_encryption_key)
    return [LocalKey(k) for k in keys]


def reader(cfg: Settings, identity: str, version: str) -> KeyProvider:
    candidates: list[KeyProvider] = []
    if identity == "local_env":
        candidates.extend(local_keys(cfg))
    else:
        ids = [v.strip() for v in cfg.aws_kms_previous_key_ids.split(",") if v.strip()]
        if cfg.kms_provider == "aws_kms":
            ids.append(cfg.aws_kms_key_id)
        candidates.extend(KMSKey(cfg, v) for v in ids)
    for key in candidates:
        if (identity, version) == (key.kek_id, key.kek_version):
            return key
    raise ValueError("Vault key unavailable")
