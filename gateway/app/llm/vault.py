"""One envelope per tenant and provider. Only fixed provider origins are routable."""

import base64
import os
import re
from typing import Literal
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException
from pydantic import SecretStr
from sqlalchemy import text

from app.core.config import get_settings
from app.core.db import tenant_session

Provider = Literal["openai", "anthropic"]
ORIGINS: dict[Provider, str] = {
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
}


def master() -> AESGCM:
    encoded = get_settings().master_encryption_key.get_secret_value()
    key = base64.b64decode(
        encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
    )
    if len(key) != 32:
        raise ValueError("Expected a 256-bit master key")
    return AESGCM(key)


def context(tenant: UUID, provider: Provider) -> bytes:
    return b"cordonplane/provider/v1/" + tenant.bytes + provider.encode()


def seal(tenant: UUID, provider: Provider, secret: SecretStr) -> bytes:
    return seal_bound(context(tenant, provider), secret)


def seal_bound(aad: bytes, secret: SecretStr) -> bytes:
    dek = AESGCM.generate_key(bit_length=256)
    wrap_nonce, nonce = os.urandom(12), os.urandom(12)
    wrapped = master().encrypt(wrap_nonce, dek, aad)
    value = AESGCM(dek).encrypt(nonce, secret.get_secret_value().encode(), aad)
    return wrap_nonce + wrapped + nonce + value


def unseal(tenant: UUID, provider: Provider, envelope: bytes) -> SecretStr:
    return unseal_bound(context(tenant, provider), envelope)


def unseal_bound(aad: bytes, envelope: bytes) -> SecretStr:
    # v1: 12-byte nonce, wrapped 32-byte DEK + 16-byte tag, nonce, sealed value.
    dek = master().decrypt(envelope[:12], envelope[12:60], aad)
    value = AESGCM(dek).decrypt(envelope[60:72], envelope[72:], aad)
    if not re.fullmatch(rb"[!-~]{12,1024}", value):
        raise ValueError("Invalid credential")
    return SecretStr(value.decode())


async def credential(tenant: UUID, provider: Provider) -> SecretStr:
    async with tenant_session(tenant) as session:
        value = await session.scalar(
            text("""
            SELECT encrypted_api_key FROM tenant_provider_credentials
            WHERE tenant_id=:tenant AND provider=:provider AND is_active
              AND key_nonce_or_version=1 AND upstream_base_url=:origin
        """),
            {"tenant": tenant, "provider": provider, "origin": ORIGINS[provider]},
        )
    if value is None:
        raise HTTPException(404, "Provider not configured")
    return unseal(tenant, provider, value)
