"""Admin JWT verification. Only stored tenant configuration can select a network target."""

import asyncio
import json
import re
from collections import OrderedDict
from dataclasses import dataclass
from time import monotonic
from typing import Any, Literal
from uuid import UUID

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from sqlalchemy import text
from starlette.datastructures import Headers
from starlette.requests import Request

from app.audit.siem import endpoint
from app.auth.preauth import check_preauth
from app.core.db import tenant_session
from app.core.public_http import PublicAddressTransport
from app.middleware.auth import Principal

Role = Literal["viewer", "operator", "admin"]
RANK = {"viewer": 1, "operator": 2, "admin": 3}


class UnmappedRole(Exception):
    pass


@dataclass
class Entry:
    keys: list[dict[str, Any]]
    expires: float
    retry: float


_cache: OrderedDict[tuple[UUID, str, UUID, str], Entry] = OrderedDict()
_locks = [asyncio.Lock() for _ in range(64)]


async def fetch_keys(uri: str) -> list[dict[str, Any]]:
    url = endpoint(uri)
    async with asyncio.timeout(5):
        transport = await asyncio.to_thread(PublicAddressTransport, trust_env=False)
        async with (
            httpx.AsyncClient(
                transport=transport, follow_redirects=False, trust_env=False
            ) as client,
            client.stream(
                "GET", url, headers={"Accept-Encoding": "identity"}
            ) as response,
        ):
            response.raise_for_status()
            body = bytearray()
            async for chunk in response.aiter_raw():
                body.extend(chunk)
                if len(body) > 262144:
                    raise ValueError
    keys = json.loads(body)["keys"]
    if (
        not isinstance(keys, list)
        or len(keys) > 128
        or not all(isinstance(k, dict) for k in keys)
    ):
        raise ValueError
    return keys


async def signing_key(tenant: UUID, config: Any, kid: str, alg: str) -> Any:
    cache_id = (tenant, config.jwks_uri, config.id, str(config.updated_at))
    async with _locks[hash(cache_id) % len(_locks)]:
        now = monotonic()
        entry = _cache.get(cache_id)
        fresh = entry is not None and now < entry.expires
        if (
            entry is None
            or not fresh
            or not any(k.get("kid") == kid for k in entry.keys)
        ):
            if entry and now < entry.retry:
                raise ValueError
            # Reserve cooldown before I/O, including failed refreshes. Keep valid old keys on error.
            if entry is None:
                entry = Entry([], 0, 0)
                _cache[cache_id] = entry
                if len(_cache) > 256:
                    _cache.popitem(last=False)
            entry.retry = now + 30
            keys = await fetch_keys(config.jwks_uri)
            entry.keys, entry.expires = keys, now + 600
            if not fresh and any(k.get("kid") == kid for k in keys):
                entry.retry = 0
        matches = [k for k in entry.keys if k.get("kid") == kid]
    if len(matches) != 1:
        raise ValueError
    jwk = matches[0]
    if (
        jwk.get("alg", alg) != alg
        or jwk.get("use", "sig") != "sig"
        or "verify" not in jwk.get("key_ops", ["verify"])
        or "d" in jwk
    ):
        raise ValueError
    if alg == "RS256":
        if jwk.get("kty") != "RSA":
            raise ValueError
    elif jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError
    key = jwt.PyJWK.from_dict(jwk, algorithm=alg).key
    if (
        isinstance(key, rsa.RSAPublicKey)
        and key.key_size >= 2048
        or isinstance(key, ec.EllipticCurvePublicKey)
    ):
        return key
    raise ValueError


def is_jwt_bearer(headers: Headers) -> bool:
    scheme, _, token = headers.get("authorization", "").partition(" ")
    return scheme.lower() == "bearer" and token.count(".") == 2


async def authenticate_jwt(request: Request) -> Principal | None:
    headers = request.headers
    if headers.getlist("x-api-key") or len(headers.getlist("authorization")) != 1:
        return None
    scheme, _, token = headers["authorization"].partition(" ")
    if (
        scheme.lower() != "bearer"
        or len(token) > 16384
        or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token)
    ):
        return None
    try:
        header = jwt.get_unverified_header(token)
        kid, alg = header["kid"], header["alg"]
        if (
            alg not in ("RS256", "ES256")
            or not isinstance(kid, str)
            or not 1 <= len(kid) <= 256
            or not kid.strip()
            or "crit" in header
        ):
            return None
        hint = jwt.decode(token, options={"verify_signature": False})
        tenant = UUID(hint["tenant_id"])
        issuer = hint["iss"]
        if (
            not isinstance(issuer, str)
            or len(issuer) > 2048
            or not issuer.isascii()
            or "\x00" in issuer
        ):
            return None
    except (
        jwt.PyJWTError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
    ):
        return None
    await check_preauth(request)
    async with tenant_session(tenant) as session:
        config = (
            await session.execute(
                text("""
            SELECT p.* FROM tenant_oidc_providers p JOIN tenants t ON p.tenant_id=t.id
            WHERE p.tenant_id=:tenant AND p.issuer_url=:issuer AND p.is_active AND t.status='active'
        """),
                {"tenant": tenant, "issuer": issuer},
            )
        ).one_or_none()
    if config is None:
        return None
    try:
        key = await signing_key(tenant, config, kid, alg)
        claims = jwt.decode(
            token,
            key,
            algorithms=[alg],
            issuer=config.issuer_url,
            audience=config.audience,
            leeway=30,
            options={"require": ["iss", "aud", "exp", "nbf", "sub", "tenant_id"]},
        )
        sub = claims["sub"]
        if (
            claims["tenant_id"] != str(tenant)
            or not isinstance(sub, str)
            or not sub.strip()
            or len(sub) > 255
            or not sub.isascii()
            or not sub.isprintable()
            or any(type(claims[name]) is not int for name in ("exp", "nbf"))
            or claims["exp"] <= claims["nbf"]
        ):
            return None
    except (
        jwt.PyJWTError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        RecursionError,
        httpx.HTTPError,
        OSError,
    ):
        return None
    values = claims.get(config.role_claim)
    mapping = config.role_mapping_json
    if isinstance(mapping, str):
        mapping = json.loads(mapping)
    roles = [
        mapping[v]
        for v in (values if isinstance(values, list) else [values])
        if isinstance(v, str) and mapping.get(v) in RANK
    ]
    if not roles:
        raise UnmappedRole
    return Principal(tenant, sub, max(roles, key=RANK.__getitem__), "oidc")
