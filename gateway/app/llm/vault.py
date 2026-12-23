"""One envelope per tenant and provider. Only fixed provider origins are routable."""

import os
import re
from collections.abc import Mapping
from typing import Any, Literal
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException
from pydantic import SecretStr
from sqlalchemy import text

from app.core.config import get_settings
from app.core.db import tenant_session
from app.core.keys import Context, KeyProvider, active, local_keys, reader

Provider = Literal["openai", "anthropic"]
ORIGINS: dict[Provider, str] = {
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
}


def context(tenant: UUID, provider: Provider) -> Context:
    return Context(tenant, "provider", provider)


async def seal_bound(
    ctx: Context, secret: SecretStr, provider: KeyProvider | None = None
) -> dict[str, object]:
    key = provider or active(get_settings())
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    sealed = nonce + AESGCM(dek).encrypt(
        nonce, secret.get_secret_value().encode(), ctx.aad()
    )
    return {
        "sealed": sealed,
        "wrapped_dek": await key.wrap_dek(dek, ctx),
        "kek_id": key.kek_id,
        "kek_version": key.kek_version,
    }


async def unseal_bound(ctx: Context, row: Mapping[str, Any]) -> SecretStr:
    cfg = get_settings()
    encrypted = row["sealed"]
    if (
        row["wrapped_dek"] is None
        and row["kek_id"] is None
        and row["kek_version"] is None
    ):
        # v1 concatenates the 60-byte wrapped DEK and the encrypted payload.
        for local in local_keys(cfg):
            try:
                dek = local.legacy_dek(encrypted, ctx)
                break
            except InvalidTag:
                continue
        else:
            raise InvalidTag
        encrypted = encrypted[60:]
        aad = ctx.legacy()
    else:
        key = reader(cfg, row["kek_id"], row["kek_version"])
        dek = await key.unwrap_dek(row["wrapped_dek"], ctx)
        aad = ctx.aad()
    if len(dek) != 32:
        raise InvalidTag
    value = AESGCM(dek).decrypt(encrypted[:12], encrypted[12:], aad)
    if not re.fullmatch(rb"[!-~]{12,1024}", value):
        raise ValueError("Invalid credential")
    return SecretStr(value.decode())


async def credential(tenant: UUID, provider: Provider) -> SecretStr:
    async with tenant_session(tenant) as session:
        result = await session.execute(
            text("""
            SELECT encrypted_api_key AS sealed,wrapped_dek,kek_id,kek_version FROM tenant_provider_credentials
            WHERE tenant_id=:tenant AND provider=:provider AND is_active
              AND key_nonce_or_version IN (1,2) AND upstream_base_url=:origin
        """),
            {"tenant": tenant, "provider": provider, "origin": ORIGINS[provider]},
        )
        value = result.mappings().one_or_none()
    if value is None:
        raise HTTPException(404, "Provider not configured")
    return await unseal_bound(context(tenant, provider), dict(value))
