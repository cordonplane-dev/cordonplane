import asyncio
import json
from pathlib import Path
from time import time
from unittest.mock import AsyncMock, MagicMock, Mock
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
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.admin import oidc as config_api
from app.auth import oidc, preauth
from app.core import redis
from app.core.db import tenant_session
from app.main import app
from app.middleware import auth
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


@pytest.fixture(autouse=True)
def limiter(monkeypatch):
    client = MagicMock()
    client.now = 12
    client.__aenter__.return_value = client
    counts = {}

    async def evaluate(script, numkeys, key, window, maximum):
        assert script == preauth.CHECK_WINDOW and numkeys == 1
        bucket = (key, client.now // window)
        counts[bucket] = counts.get(bucket, 0) + 1
        return window - client.now % window if counts[bucket] > maximum else 0

    client.eval = AsyncMock(side_effect=evaluate)
    monkeypatch.setattr(preauth, "redis_client", Mock(return_value=client))
    return client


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
        monkeypatch.setattr(preauth, "get_settings", redis.get_settings)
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
async def test_reject_before_lookup(local, keys, monkeypatch, changes, limiter):
    api, _, requests, _, _ = local
    lookup = Mock(side_effect=AssertionError("unexpected provider lookup"))
    monkeypatch.setattr(oidc, "tenant_session", lookup)
    monkeypatch.setattr(auth, "lookup", AsyncMock())
    headers = bearer(keys, alg="ES256", **changes)
    assert (await api.get(ME, headers=headers)).status_code == 401
    lookup.assert_not_called()
    auth.lookup.assert_not_awaited()
    limiter.eval.assert_not_awaited()
    assert not requests


async def test_malformed_jwt_skips_both_lookups(local, keys, limiter, monkeypatch):
    api, _, requests, _, _ = local
    monkeypatch.setattr(auth, "lookup", AsyncMock())
    monkeypatch.setattr(oidc, "tenant_session", Mock())
    prefix = bearer(keys, alg="ES256")["Authorization"].rsplit(".", 1)[0]
    for value in ("Bearer ", "Bearer a.b.c", prefix + ".", prefix + ".!!"):
        assert (await api.get(ME, headers={"Authorization": value})).status_code == 401
    auth.lookup.assert_not_awaited()
    oidc.tenant_session.assert_not_called()
    limiter.eval.assert_not_awaited()
    assert not requests


async def test_preauth_window(local, keys, limiter, monkeypatch):
    api, _, requests, _, _ = local
    settings = redis.get_settings()
    settings.oidc_preauth_max_requests = 2
    settings.oidc_preauth_window_seconds = 10
    monkeypatch.setattr(auth, "lookup", AsyncMock())
    monkeypatch.setattr(oidc, "tenant_session", Mock(wraps=oidc.tenant_session))
    headers = bearer(keys, alg="ES256")
    assert len(headers["Authorization"]) < 512
    for _ in range(2):
        assert (await api.get(ME, headers=headers)).status_code == 200
    assert oidc.tenant_session.call_count == 2
    oidc.tenant_session.reset_mock()
    oidc._cache.clear()
    requests.clear()
    burst = await asyncio.gather(*(api.get(ME, headers=headers) for _ in range(5)))
    for response in burst:
        assert response.status_code == 429
        assert response.headers["retry-after"] == "8"
    auth.lookup.assert_not_awaited()
    oidc.tenant_session.assert_not_called()
    assert not requests
    key, window, maximum = limiter.eval.await_args.args[2:]
    assert (window, maximum) == (10, 2)
    assert key.startswith("offline:oidc-preauth:")
    assert "127.0.0.1" not in key and str(TENANT) not in key
    limiter.now = 20
    assert (await api.get(ME, headers=headers)).status_code == 200
    oidc.tenant_session.assert_called_once_with(TENANT)


async def test_concurrent_peer_limits(local, keys, limiter, monkeypatch):
    monkeypatch.setattr(oidc, "_locks", [asyncio.Lock() for _ in oidc._locks])
    settings = redis.get_settings()
    settings.oidc_preauth_max_requests = 2
    settings.oidc_preauth_window_seconds = 10
    headers = bearer(keys, alg="ES256")
    peers = ["192.0.2.1"] * 6 + ["192.0.2.2"] * 2
    ready = asyncio.Barrier(len(peers))
    evaluate = limiter.eval.side_effect

    async def contended(*args):
        await ready.wait()
        return await evaluate(*args)

    limiter.eval.side_effect = contended

    async def request(peer):
        transport = httpx.ASGITransport(app=app, client=(peer, 1234))
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway") as api:
            return await api.get(ME, headers=headers)

    async with asyncio.timeout(10):
        responses = await asyncio.gather(*(request(peer) for peer in peers))
    assert sorted(r.status_code for r in responses[:6]) == [200, 200, 429, 429, 429, 429]
    assert all(r.headers["retry-after"] == "8" for r in responses if r.status_code == 429)
    assert all(r.status_code == 200 for r in responses[6:])


async def test_peer_buckets(local, keys):
    redis.get_settings().oidc_preauth_max_requests = 1
    headers = bearer(keys)
    for host, expected in (
        ("192.0.2.1", 200),
        ("::ffff:192.0.2.1", 429),
        ("192.0.2.2", 200),
        ("2001:db8::1", 200),
        ("2001:db8:0:0::1", 429),
    ):
        transport = httpx.ASGITransport(app=app, client=(host, 1234))
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway") as api:
            assert (await api.get(ME, headers=headers)).status_code == expected


@pytest.mark.parametrize("trusted", [False, True])
async def test_forwarded_buckets(local, keys, trusted):
    api, *_ = local
    settings = redis.get_settings()
    settings.oidc_preauth_max_requests = 1
    assert settings.trust_proxy_headers is False
    settings.trust_proxy_headers = trusted
    headers = bearer(keys)
    for forwarded, expected in (
        ("192.0.2.1", 200),
        ("192.0.2.2", 200 if trusted else 429),
        ("192.0.2.1", 429),
        ("invalid", 200 if trusted else 429),
        ("192.0.2.3, 192.0.2.4", 429),
    ):
        response = await api.get(ME, headers={**headers, "X-Forwarded-For": forwarded})
        assert response.status_code == expected
    repeated = [*headers.items(), ("X-Forwarded-For", "192.0.2.5"),
                ("X-Forwarded-For", "192.0.2.6")]
    assert (await api.get(ME, headers=repeated)).status_code == 429


async def test_preauth_unavailable(local, keys, limiter, monkeypatch, caplog):
    api, _, requests, _, _ = local
    monkeypatch.setattr(auth, "lookup", AsyncMock())
    monkeypatch.setattr(oidc, "tenant_session", Mock())
    limiter.eval.side_effect = RedisError("private-redis-error")
    headers = bearer(keys, alg="ES256")
    response = await api.get(ME, headers=headers)
    assert response.status_code == 503
    assert response.json() == {"detail": "Gateway unavailable"}
    assert "private-redis-error" not in caplog.text
    assert headers["Authorization"] not in caplog.text
    auth.lookup.assert_not_awaited()
    oidc.tenant_session.assert_not_called()
    assert not requests


async def test_preauth_exclusions_and_disable(local, keys, limiter, monkeypatch):
    api, *_ = local
    monkeypatch.setattr("app.main.check_database", AsyncMock(return_value=True))
    monkeypatch.setattr("app.main.check_redis", AsyncMock(return_value=True))
    headers = bearer(keys)
    for path in ("/healthz", "/readyz"):
        assert (await api.get(path, headers=headers)).status_code == 200
    assert (await api.get("/metrics", headers=headers)).status_code in (200, 401, 404)
    for credentials in (ADMIN, {"Authorization": "Bearer " + ADMIN["X-API-Key"]}):
        assert (await api.get(ME, headers=credentials)).status_code == 200
    redis.get_settings().oidc_preauth_enabled = False
    assert (await api.get(ME, headers=headers)).status_code == 200
    preauth.redis_client.assert_not_called()
    limiter.eval.assert_not_awaited()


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
    now = oidc.monotonic()
    monkeypatch.setattr(oidc, "monotonic", lambda: now)
    lookup = oidc.signing_key

    async def burst():
        ready = asyncio.Barrier(8)

        async def contended(*args, **kwargs):
            await ready.wait()
            return await lookup(*args, **kwargs)

        monkeypatch.setattr(oidc, "signing_key", contended)
        async with asyncio.timeout(10):
            responses = await asyncio.gather(
                *(api.get(ME, headers=bearer(keys, kid=f"unknown-{i}")) for i in range(8))
            )
        assert all(response.status_code == 401 for response in responses)

    await burst()
    assert len(requests) == 1
    now += 29
    await burst()
    assert len(requests) == 1
    now += 1
    await burst()
    assert len(requests) == 2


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
