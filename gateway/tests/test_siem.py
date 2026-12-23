import asyncio
import base64
import hmac
import json
from pathlib import Path
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from alembic.script import ScriptDirectory
from cryptography.exceptions import InvalidTag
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
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.admin import siem as admin_siem
from app.audit import siem, writer
from app.core.db import tenant_session
from app.llm import vault
from app.middleware.auth import Principal

PATH = "/v1/admin/siem"
OTHER = fixture_headers(1, "admin")
pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def local(monkeypatch):
    async with offline_gateway(tenants=2) as (api, _, engine):
        settings = writer.get_settings()
        settings.master_encryption_key = SecretStr(
            base64.urlsafe_b64encode(bytes(range(32))).decode()
        )
        monkeypatch.setattr(vault, "get_settings", lambda: settings)
        with engine.begin() as conn:
            conn.exec_driver_sql("""CREATE TABLE tenant_siem_sinks (
                id UUIDTEXT PRIMARY KEY,tenant_id UUIDTEXT,name TEXT,endpoint_url TEXT,
                encrypted_signing_secret BLOB,wrapped_dek BLOB,kek_id TEXT,kek_version TEXT,secret_last4 TEXT,is_active BOOLVAL,
                last_delivery_status TEXT,last_delivery_at DATETIMEVAL,
                created_at DATETIMEVAL DEFAULT CURRENT_TIMESTAMP,updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )""")

        def blocked(*args, **kwargs):
            pytest.fail("Unmocked webhook transport")

        monkeypatch.setattr(siem, "PublicAddressTransport", blocked)

        async def resolve(host, port, **kwargs):
            ip = "93.184.216.34" if host == "collector.invalid" else host
            return [(0, 0, 0, "", (ip, port))]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
        await seed_policies(api)
        yield api, engine


async def create(api):
    secret = uuid4().hex
    response = await api.post(
        PATH,
        headers=ADMIN,
        json={
            "name": "demo",
            "endpoint_url": "https://collector.invalid/log",
            "signing_secret": secret,
        },
    )
    assert response.status_code == 201
    assert (
        secret not in response.text and "encrypted_signing_secret" not in response.text
    )
    assert response.json()["secret_last4"] == secret[-4:]
    return PATH + "/" + response.json()["id"], secret


@pytest.mark.parametrize(
    "url",
    [
        "http://collector.invalid",
        "https://127.0.0.1",
        "https://[::1]",
        "https://10.1.2.3",
        "https://169.254.169.254",
        "https://localhost",
        "https://user@collector.invalid",
        "https://collector.invalid/?secret=x",
    ],
)
async def test_ssrf(local, url):
    api, _ = local
    result = await api.post(
        PATH,
        headers=ADMIN,
        json={"name": "demo", "endpoint_url": url, "signing_secret": uuid4().hex},
    )
    assert result.status_code == 422 and url not in result.text


async def test_crud_and_isolation(local, monkeypatch):
    api, engine = local
    path, secret = await create(api)
    assert (await api.get(PATH, headers=USER)).status_code == 403
    assert (await api.get(PATH, headers=OTHER)).json() == []
    assert (await api.delete(path, headers=OTHER)).status_code == 404
    assert (
        await api.patch(path, headers=OTHER, json={"is_active": False})
    ).status_code == 404
    assert (await api.post(path + "/test", headers=OTHER)).status_code == 404
    with engine.begin() as conn:
        envelope = dict(
            conn.execute(
                text(
                    "SELECT id,encrypted_signing_secret AS sealed,wrapped_dek,kek_id,kek_version FROM tenant_siem_sinks"
                )
            )
            .mappings()
            .one()
        )
        identity = envelope["id"]
        assert secret.encode() not in envelope["sealed"]
        with pytest.raises(InvalidTag):
            await vault.unseal_bound(siem.binding(uuid4(), identity), envelope)
    assert (
        await api.patch(
            path, headers=ADMIN, json={"endpoint_url": "https://192.168.1.1"}
        )
    ).status_code == 422
    rotated = uuid4().hex
    response = await api.patch(
        path, headers=ADMIN, json={"signing_secret": rotated, "is_active": False}
    )
    assert (
        response.json()["secret_last4"] == rotated[-4:] and rotated not in response.text
    )
    assert not response.json()["is_active"]
    requests = []

    def handle(request):
        requests.append(request)
        return httpx.Response(204)

    monkeypatch.setattr(
        siem, "PublicAddressTransport", lambda **kw: httpx.MockTransport(handle)
    )
    result = await api.post(path + "/test", headers=ADMIN)
    assert result.json() == {"status": "delivered", "http_code": 204}
    (request,) = requests
    assert json.loads(request.content)["type"] == "siem.test"
    ts = request.headers["X-CordonPlane-Timestamp"]
    expected = hmac.digest(
        rotated.encode(), ts.encode() + b"." + request.content, "sha256"
    ).hex()
    assert request.headers["X-CordonPlane-Signature"] == "sha256=" + expected
    assert (await api.delete(path, headers=ADMIN)).status_code == 204
    assert (await api.get(PATH, headers=ADMIN)).json() == []


@pytest.mark.parametrize("failure", ["timeout", "failed"])
async def test_delivery_outside_request(local, monkeypatch, failure):
    api, _ = local
    await create(api)
    started = asyncio.Event()
    release = asyncio.Event()
    attempts = []

    async def handle(request):
        attempts.append(request)
        started.set()
        await release.wait()
        if failure == "timeout":
            raise httpx.ReadTimeout("synthetic")
        return httpx.Response(500)

    monkeypatch.setattr(
        siem, "PublicAddressTransport", lambda **kw: httpx.MockTransport(handle)
    )
    async with siem.dispatching() as queue:
        task = asyncio.create_task(
            api.post(
                INVOKE,
                headers=USER,
                json=invocation(
                    "run_readonly_sql", {"query": "SELECT * FROM customers"}
                ),
            )
        )
        await asyncio.wait_for(started.wait(), 15)
        result = await asyncio.wait_for(task, 2)
        assert result.status_code == 200
        assert json.loads(attempts[0].content)["id"] == result.json()["audit_event_id"]
        release.set()
        await asyncio.wait_for(queue.join(), 5)
    assert len(attempts) == 3
    (sink,) = (await api.get(PATH, headers=ADMIN)).json()
    assert sink["last_delivery_status"] == failure and sink["last_delivery_at"]


async def test_export_and_rollback(local, monkeypatch):
    api, _ = local
    send = AsyncMock()
    monkeypatch.setattr(siem, "send", send)
    await create(api)
    params = {
        "actor_id": "private@example.org",
        "tool_name": "private@example.org",
        "decision": "deny",
        "payload": {"token": uuid4().hex},
    }
    async with siem.dispatching() as queue:
        with pytest.raises(ValueError, match="rollback"):
            async with tenant_session(TENANT) as session:
                await writer.write_event(session, TENANT, **params)
                raise ValueError("rollback")
        await queue.join()
        send.assert_not_awaited()
    for _ in range(204):
        await writer.append_audit_event(TENANT, **params)
    path = "/v1/admin/audit/export"
    assert (await api.get(path, headers=OTHER)).text == ""
    assert (await api.get(path + "?limit=10001", headers=ADMIN)).status_code == 422
    assert (
        await api.get(path + "?from_seq=3&to_seq=2", headers=ADMIN)
    ).status_code == 422
    result = await api.get(
        path + "?format=ndjson&from_seq=2&to_seq=203&limit=201", headers=ADMIN
    )
    assert result.headers["content-type"] == "application/x-ndjson"
    assert "attachment" in result.headers["content-disposition"]
    assert "private@" not in result.text and "token" not in result.text
    assert [json.loads(line)["seq"] for line in result.text.splitlines()] == list(
        range(2, 203)
    )


@pytest.mark.integration
async def test_real_sink_rls(isolated_gateway, monkeypatch):
    owner, schema = isolated_gateway
    a, b = uuid4(), uuid4()
    async with owner.begin() as conn:
        await conn.execute(text(f"SET LOCAL search_path TO {schema}"))
        for tenant in (a, b):
            await conn.execute(
                text("INSERT INTO tenants(id,name,slug) VALUES (:id,'fixture',:slug)"),
                {"id": tenant, "slug": str(tenant)},
            )
    insert = text("""INSERT INTO tenant_siem_sinks(id,tenant_id,name,endpoint_url,encrypted_signing_secret,secret_last4)
    VALUES (:id,:tenant,'fixture','https://collector.invalid',:value,'demo')""")
    async with tenant_session(a) as session:
        await session.execute(insert, {"tenant": a, "id": uuid4(), "value": b"fixture"})
        assert await session.scalar(text("SELECT count(*) FROM tenant_siem_sinks")) == 1
    async with tenant_session(b) as session:
        assert await session.scalar(text("SELECT count(*) FROM tenant_siem_sinks")) == 0
        assert (
            await session.scalar(text("DELETE FROM tenant_siem_sinks RETURNING id"))
            is None
        )
    with pytest.raises(DBAPIError) as denied:
        async with tenant_session(b) as session:
            await session.execute(
                insert, {"tenant": a, "id": uuid4(), "value": b"fixture"}
            )
    assert denied.value.orig.sqlstate == "42501"

    # Exercise the actual envelope, commit callback and timestamp guard on PostgreSQL.
    monkeypatch.setattr(siem, "public_address", AsyncMock(return_value="93.184.216.34"))
    delivered = []

    def accept(request):
        delivered.append(json.loads(request.content))
        return httpx.Response(202)

    monkeypatch.setattr(
        siem, "PublicAddressTransport", lambda **kw: httpx.MockTransport(accept)
    )
    admin = Principal(b, "fixture", "admin")
    sink = await admin_siem.create_sink(
        admin,
        admin_siem.SinkCreate(
            name="test",
            endpoint_url="https://collector.invalid",
            signing_secret=SecretStr(uuid4().hex),
        ),
    )
    await admin_siem.change_sink(
        admin, sink.id, admin_siem.SinkPatch(signing_secret=SecretStr(uuid4().hex))
    )
    async with siem.dispatching() as queue:
        event = await writer.append_audit_event(
            b, actor_id="fixture", tool_name="fixture", decision="allow", payload={}
        )
        await asyncio.wait_for(queue.join(), 15)
    assert [item["id"] for item in delivered] == [str(event["id"])]
    (saved,) = await admin_siem.sinks(admin)
    assert saved.last_delivery_status == "delivered" and saved.last_delivery_at
    await admin_siem.delete_sink(admin, sink.id)


async def test_offline_migration_policy(monkeypatch):
    migrations = ScriptDirectory(str(Path(__file__).resolve().parents[1] / "alembic"))
    revision = migrations.get_revision("0006_siem_sinks")
    execute = Mock()
    monkeypatch.setattr(revision.module.op, "execute", execute)
    revision.module.upgrade()
    sql = " ".join(" ".join(c.args[0] for c in execute.call_args_list).split())
    for mode in ("ENABLE", "FORCE"):
        assert f"ALTER TABLE tenant_siem_sinks {mode} ROW LEVEL SECURITY" in sql
    predicate = (
        "(tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)"
    )
    assert (
        "FOR ALL TO cordon_app USING " + predicate + " WITH CHECK " + predicate in sql
    )
    assert "BYPASSRLS" not in sql


async def test_mixed_dns_and_rebinding(local, monkeypatch):
    api, _ = local
    path, _ = await create(api)
    monkeypatch.setattr(
        asyncio.get_running_loop(),
        "getaddrinfo",
        AsyncMock(
            return_value=[
                (0, 0, 0, "", ("93.184.216.34", 443)),
                (0, 0, 0, "", ("169.254.169.254", 443)),
            ]
        ),
    )
    assert (
        await api.patch(
            path, headers=ADMIN, json={"endpoint_url": "https://mixed.invalid"}
        )
    ).status_code == 422
    from app.core.public_http import PublicAddressTransport

    monkeypatch.setattr(siem, "PublicAddressTransport", PublicAddressTransport)
    transport = AsyncMock()
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", transport)
    result = await api.post(path + "/test", headers=ADMIN)
    assert result.json() == {"status": "failed", "http_code": None}
    transport.assert_not_awaited()
