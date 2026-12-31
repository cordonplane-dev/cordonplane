import asyncio
import json
from pathlib import Path
from time import time
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import httpx
import jwt
import pytest
import pytest_asyncio
from alembic.script import ScriptDirectory
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from evals.offline_gateway import (
    ADMIN,
    INVOKE,
    TENANT,
    USER,
    fixture_headers,
    invocation,
    offline_gateway,
    seed_policies,
)
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.admin import oidc as config_api
from app.auth import oidc
from app.core.db import tenant_session
from app.main import app
from app.middleware.auth import Principal

pytestmark = pytest.mark.asyncio
BASE = "/v1/admin/"
PATH = BASE + "oidc"
ME = BASE + "me"
CONFIG = {
    "issuer_url": "https://issuer.invalid",
    "jwks_uri": "https://issuer.invalid/keys",
    "audience": "gateway",
    "role_claim": "groups",
    "role_mapping_json": {"read": "viewer", "review": "operator", "manage": "admin"},
}
OTHER = fixture_headers(1, "admin")


@pytest.fixture(scope="module")
def keys():
    return {
        "RS256": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "ES256": ec.generate_private_key(ec.SECP256R1()),
    }


def bearer(
    keys, role="read", alg="RS256", kid=None, omit=None, extra_headers=None, **kwargs
):
    now = int(time())
    data = {
        "iss": CONFIG["issuer_url"],
        "aud": "gateway",
        "sub": "member",
        "tenant_id": str(TENANT),
        "exp": now + 600,
        "nbf": now - 120,
        "groups": role,
        **kwargs,
    }
    data.pop(omit, None)
    headers = {} if omit == "kid" else {"kid": alg if kid is None else kid}
    token = jwt.encode(
        data, keys.get(alg), algorithm=alg, headers={**headers, **(extra_headers or {})}
    )
    return {"Authorization": "Bearer " + token}


@pytest_asyncio.fixture
async def local(monkeypatch, keys):
    oidc._cache.clear()
    monkeypatch.setattr(
        asyncio.get_running_loop(),
        "getaddrinfo",
        AsyncMock(return_value=[(0, 0, 0, "", ("93.184.216.34", 443))]),
    )
    jwks = [
        dict(
            json.loads(
                jwt.algorithms.get_default_algorithms()[alg].to_jwk(key.public_key())
            ),
            kid=alg,
            alg=alg,
        )
        for alg, key in keys.items()
    ]
    requests = []

    def fetch(request):
        requests.append(request)
        assert str(request.url) == CONFIG["jwks_uri"]
        assert "authorization" not in request.headers
        return httpx.Response(
            200, stream=httpx.ByteStream(json.dumps({"keys": jwks}).encode())
        )

    monkeypatch.setattr(
        oidc, "PublicAddressTransport", lambda **kw: httpx.MockTransport(fetch)
    )
    async with offline_gateway(tenants=2) as (api, _, engine):
        response = await api.post(PATH, headers=ADMIN, json=CONFIG)
        assert response.status_code == 201, response.text
        yield api, PATH + "/" + response.json()["id"], requests, jwks, engine


async def test_config_isolation_and_key_compatibility(local, keys):
    api, path, _, _, _ = local
    for headers in (ADMIN, {"Authorization": "Bearer " + ADMIN["X-API-Key"]}):
        assert (await api.get(ME, headers=headers)).json() == {
            "tenant_id": str(TENANT),
            "role": "admin",
            "actor_type": "api_key",
            "actor_sub": "admin",
        }
    assert (await api.get(ME, headers=USER)).status_code == 403
    assert (await api.get(PATH, headers=OTHER)).json() == []
    assert (await api.delete(path, headers=OTHER)).status_code == 404
    assert (
        await api.patch(path, headers=OTHER, json={"is_active": False})
    ).status_code == 404
    assert (await api.post(PATH, headers=ADMIN, json=CONFIG)).status_code == 409
    headers = bearer(keys, "manage")
    assert (await api.get(PATH, headers=headers)).status_code == 200
    assert (
        await api.patch(path, headers=headers, json={"is_active": False})
    ).status_code == 200
    assert (await api.get(ME, headers=headers)).status_code == 401
    assert (await api.delete(path, headers=ADMIN)).status_code == 204
    assert (await api.get(ME, headers=headers)).status_code == 401
    events = (await api.get(BASE + "audit", headers=ADMIN)).json()
    assert [(e["actor_sub"], e["actor_type"], e["actor_role"]) for e in events] == [
        ("admin", "api_key", "admin"),
        ("member", "oidc", "admin"),
        ("admin", "api_key", "admin"),
    ]
    assert (await api.post(BASE + "audit/verify", headers=ADMIN)).json()["verified"]


@pytest.mark.parametrize("field", ["issuer_url", "jwks_uri"])
@pytest.mark.parametrize(
    "url",
    [
        "http://bad.invalid",
        "https://localhost",
        "https://10.0.0.1",
        "https://127.0.0.1",
        "https://169.254.169.254",
    ],
)
async def test_ssrf(local, monkeypatch, field, url):
    api, path, *_ = local
    monkeypatch.setattr(
        asyncio.get_running_loop(),
        "getaddrinfo",
        AsyncMock(return_value=[(0, 0, 0, "", (httpx.URL(url).host, 443))]),
    )
    assert (await api.patch(path, headers=ADMIN, json={field: url})).status_code == 422
    assert (
        await api.post(PATH, headers=ADMIN, json={**CONFIG, field: url})
    ).status_code == 422


async def test_signatures_claims_and_refresh(local, keys):
    api, _, requests, jwks, _ = local
    for alg in keys:
        assert (await api.get(ME, headers=bearer(keys, alg=alg))).json() == {
            "actor_sub": "member",
            "actor_type": "oidc",
            "role": "viewer",
            "tenant_id": str(TENANT),
        }
    assert len(requests) == 1
    jwks.append({**jwks[0], "kid": "new"})
    assert (await api.get(ME, headers=bearer(keys, kid="new"))).status_code == 200
    for i in range(5):
        assert (await api.get(ME, headers=bearer(keys, kid=str(i)))).status_code == 401
    assert len(requests) == 2
    now = int(time())
    for changes in (
        {"exp": now - 60},
        {"nbf": now + 90},
        {"iss": "https://evil.invalid"},
        {"aud": "wrong"},
        {"tenant_id": str(uuid4())},
        {"sub": " "},
        {"omit": "sub"},
        {"omit": "nbf"},
        {"omit": "exp"},
        {"alg": "none"},
        {"alg": "HS256", "kid": "RS256"},
    ):
        headers = bearer({**keys, "HS256": bytes(32)}, **changes)
        assert (await api.get(ME, headers=headers)).status_code == 401
    forged = bearer({"ES256": ec.generate_private_key(ec.SECP256R1())}, alg="ES256")
    assert (await api.get(ME, headers=forged)).status_code == 401
    assert (await api.get(ME, headers={**ADMIN, **bearer(keys)})).status_code == 401
    for changes in ({"omit": "groups"}, {"role": "unknown"}, {"role": ["bad"]}):
        assert (await api.get(ME, headers=bearer(keys, **changes))).status_code == 403
    assert len(requests) == 2


@pytest.mark.parametrize(
    "changes",
    [
        {"omit": "kid"},
        {"kid": ""},
        {"kid": "   "},
        {"extra_headers": {"crit": ["custom"], "custom": True}},
        {"padding": "x" * 16385},
    ],
    ids=["missing", "empty", "blank", "critical", "oversized"],
)
async def test_reject_before_lookup(local, keys, monkeypatch, changes):
    api, _, requests, _, _ = local
    lookup = Mock(side_effect=AssertionError("unexpected provider lookup"))
    monkeypatch.setattr(oidc, "tenant_session", lookup)
    assert (await api.get(ME, headers=bearer(keys, **changes))).status_code == 401
    lookup.assert_not_called()
    assert not requests


@pytest.mark.parametrize("case", ["duplicate", "private", "weak", "oversized", "many"])
async def test_reject_invalid_key_set(local, keys, case):
    api, _, requests, jwks, _ = local
    if case == "duplicate":
        jwks.append(jwks[0].copy())
    elif case == "private":
        jwks[0]["d"] = "unexpected"
    elif case == "weak":
        weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        keys = {"RS256": weak}
        jwks[0].update(
            json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(weak.public_key()))
        )
    elif case == "oversized":
        jwks[0]["padding"] = "x" * 262145
    else:
        jwks.extend({"kid": str(i)} for i in range(129 - len(jwks)))
    if case == "weak":
        with pytest.warns(jwt.warnings.InsecureKeyLengthWarning):
            headers = bearer(keys)
    else:
        headers = bearer(keys)
    assert (await api.get(ME, headers=headers)).status_code == 401
    assert len(requests) == 1


async def test_invalid_time_claims(local, keys):
    api, *_ = local
    now = int(time())
    for claims in (
        {"exp": now, "nbf": now},
        {"exp": now, "nbf": now + 1},
        {"exp": float(now + 600)},
        {"nbf": float(now - 120)},
        {"nbf": True},
        {"exp": False},
    ):
        assert (await api.get(ME, headers=bearer(keys, **claims))).status_code == 401


async def test_unknown_kid_burst(local, keys, monkeypatch):
    api, _, requests, _, _ = local
    monkeypatch.setattr(oidc, "_locks", [asyncio.Lock() for _ in oidc._locks])
    assert (await api.get(ME, headers=bearer(keys))).status_code == 200
    requests.clear()
    responses = await asyncio.gather(
        *(api.get(ME, headers=bearer(keys, kid=f"unknown-{i}")) for i in range(8))
    )
    assert all(response.status_code == 401 for response in responses)
    assert len(requests) == 1


async def test_cache_expiry_and_failed_refresh(local, keys, monkeypatch):
    api, _, requests, _, _ = local
    now = 1000
    monkeypatch.setattr(oidc, "monotonic", lambda: now)
    headers = bearer(keys)
    assert (await api.get(ME, headers=headers)).status_code == 200
    now += 599
    assert (await api.get(ME, headers=headers)).status_code == 200
    assert len(requests) == 1
    now += 1
    unavailable = AsyncMock(side_effect=httpx.ReadTimeout("fixture"))
    monkeypatch.setattr(oidc, "fetch_keys", unavailable)
    for _ in range(3):
        assert (await api.get(ME, headers=headers)).status_code == 401
    unavailable.assert_awaited_once()


async def test_matrix(local, keys):
    api, _, _, _, engine = local
    with engine.begin() as conn:
        conn.exec_driver_sql("""CREATE TABLE tenant_provider_credentials
        (id,tenant_id,provider,key_label,key_last4,upstream_base_url,is_active,created_at,updated_at)""")
        conn.exec_driver_sql("""CREATE TABLE tenant_siem_sinks
        (id,tenant_id,name,endpoint_url,secret_last4,is_active,last_delivery_status,last_delivery_at,created_at,updated_at)""")
    await seed_policies(api)
    viewer = bearer(keys)
    operator = bearer(keys, ["review", "read"])
    admin = bearer(keys, "manage")
    body = invocation("get_customer_profile", {"customer_id": "demo"}, 20)
    hold = (await api.post(INVOKE, json=body, headers=USER)).json()["approval_hold"][
        "approval_id"
    ]
    action = BASE + "hitl/" + hold + "/approve"
    assert (await api.post(action, headers=viewer)).status_code == 403
    assert (await api.post(action, headers=operator)).status_code == 200
    for headers in (viewer, operator):
        for route in (
            "policies",
            "audit",
            "audit/anchors",
            "audit/export",
            "hitl",
            "siem",
            "providers",
        ):
            assert (await api.get(BASE + route, headers=headers)).status_code == 200
        assert (await api.get(PATH, headers=headers)).status_code == 403
        for route in ("providers", "siem", "policies", "oidc"):
            assert (
                await api.delete(BASE + route + "/" + str(uuid4()), headers=headers)
            ).status_code == 403
            assert (
                await api.post(BASE + route, headers=headers, json={})
            ).status_code == 403
        assert (
            await api.post(BASE + "audit/anchor", headers=headers)
        ).status_code == 403
    result = await api.post(
        BASE + "policies",
        headers=admin,
        json={"name": "test", "cel_expression": "true", "effect": "allow"},
    )
    assert result.status_code == 201
    assert (
        await api.delete(BASE + "policies/" + result.json()["id"], headers=admin)
    ).status_code == 204
    events = (await api.get(BASE + "audit", headers=viewer)).json()
    assert events[2]["actor_role"] == "operator" and events[2]["actor_sub"] == "member"
    assert (await api.post(BASE + "audit/verify", headers=admin)).json()["verified"]
    with engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE audit_events SET actor_role='admin' WHERE actor_role='operator'"
            )
        )
    assert not (await api.post(BASE + "audit/verify", headers=admin)).json()["verified"]


async def test_offline_rls(monkeypatch):
    migration = ScriptDirectory(
        str(Path(__file__).resolve().parents[1] / "alembic")
    ).get_revision("0007_oidc")
    execute = Mock()
    monkeypatch.setattr(migration.module.op, "execute", execute)
    migration.module.upgrade()
    sql = " ".join(" ".join(c.args[0] for c in execute.call_args_list).split())
    for mode in ("ENABLE", "FORCE"):
        assert f"ALTER TABLE tenant_oidc_providers {mode} ROW LEVEL SECURITY" in sql
    predicate = (
        "(tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)"
    )
    assert (
        "FOR ALL TO cordon_app USING " + predicate + " WITH CHECK " + predicate in sql
    )
    assert "BYPASSRLS" not in sql


@pytest.mark.integration
async def test_postgres_rls(isolated_gateway, monkeypatch, keys):
    owner, schema = isolated_gateway
    a, b = uuid4(), uuid4()
    async with owner.begin() as conn:
        await conn.execute(text(f"SET LOCAL search_path TO {schema}"))
        for tenant in (a, b):
            await conn.execute(
                text("INSERT INTO tenants(id,name,slug) VALUES (:id,'fixture',:slug)"),
                {"id": tenant, "slug": str(tenant)},
            )
    insert = text("""INSERT INTO tenant_oidc_providers(id,tenant_id,issuer_url,audience,jwks_uri,role_claim,role_mapping_json)
        VALUES (:id,:tenant,:issuer,'gateway','https://issuer.invalid/keys','groups','{}')""")
    async with tenant_session(a) as session:
        await session.execute(
            insert, {"tenant": a, "id": uuid4(), "issuer": CONFIG["issuer_url"]}
        )
        assert (
            await session.scalar(text("SELECT count(*) FROM tenant_oidc_providers"))
            == 1
        )
    async with tenant_session(b) as session:
        assert (
            await session.scalar(text("SELECT count(*) FROM tenant_oidc_providers"))
            == 0
        )
        assert (
            await session.scalar(text("DELETE FROM tenant_oidc_providers RETURNING id"))
            is None
        )
    with pytest.raises(DBAPIError) as denied:
        async with tenant_session(b) as session:
            await session.execute(
                insert,
                {"tenant": a, "id": uuid4(), "issuer": "https://another.invalid"},
            )
    assert denied.value.orig.sqlstate == "42501"

    # Exercise asyncpg JSONB decoding, tenant selection and signed audit inserts.
    monkeypatch.setattr(config_api, "validate_endpoint", AsyncMock())
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(keys["RS256"].public_key()))
    monkeypatch.setattr(
        oidc, "fetch_keys", AsyncMock(return_value=[dict(jwk, kid="RS256")])
    )
    actor = Principal(b, "fixture", "admin")
    provider = await config_api.create_provider(
        actor, config_api.OIDCInput.model_validate(CONFIG)
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://gateway"
    ) as api:
        headers = bearer(keys, "manage", tenant_id=str(b))
        assert (await api.get(ME, headers=headers)).json()["role"] == "admin"
        response = await api.patch(
            PATH + "/" + str(provider.id), headers=headers, json={"is_active": False}
        )
        assert response.status_code == 200
        assert (await api.get(ME, headers=headers)).status_code == 401
    async with tenant_session(b) as session:
        assert (
            await session.scalar(text("SELECT actor_sub FROM audit_events WHERE seq=2"))
            == "member"
        )
