import hmac
import re
from contextvars import ContextVar
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import text
from starlette.datastructures import Headers

from app.core import db
from app.core.config import get_settings


@dataclass(frozen=True)
class Principal:
    tenant_id: UUID
    actor_id: str
    actor_role: str
    actor_type: str = "api_key"


admin_actor: ContextVar[Principal | None] = ContextVar("admin_actor",default=None)

def key_digest(token: str) -> str:
    secret = get_settings().hmac_signing_secret.get_secret_value().encode()
    return hmac.digest(secret, token.encode(), "sha256").hex()


async def lookup(digest: str) -> tuple[str, Principal] | None:
    sessions = db.session_factory()
    async with sessions.begin() as session:
        await session.execute(
            text("SELECT set_config('app.auth_digest', :digest, true)"),
            {"digest": digest},
        )
        row = (
            await session.execute(
                text("""
            SELECT k.key_hash, k.tenant_id, k.actor_id, k.actor_role
            FROM tenant_api_keys k JOIN tenants t ON t.id = k.tenant_id
            WHERE k.key_hash = :digest AND k.active AND t.status = 'active'
        """),
                {"digest": digest},
            )
        ).one_or_none()
        if row is None:
            return None
        return row.key_hash, Principal(row.tenant_id, row.actor_id, row.actor_role)


async def authenticate(headers: Headers) -> Principal | None:
    bearer = headers.getlist("authorization")
    keys = headers.getlist("x-api-key")
    if len(bearer) + len(keys) != 1:
        return None
    if bearer:
        scheme, _, token = bearer[0].partition(" ")
        if scheme.lower() != "bearer":
            return None
    else:
        token = keys[0]
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]{1,512}={0,2}", token):
        return None
    digest = key_digest(token)
    result = await lookup(digest)
    if result and hmac.compare_digest(digest, result[0]):
        return result[1]
    return None
