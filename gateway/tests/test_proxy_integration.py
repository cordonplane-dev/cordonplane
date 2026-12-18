import asyncio
import runpy
import secrets
from functools import partial
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import text

from app.audit.hash_chain import verify_chain
from app.budget import enforcer
from app.core import db
from app.core.config import get_settings
from app.core.redis import redis_client
from app.main import app
from app.middleware.auth import key_digest


@pytest.mark.integration
@pytest.mark.asyncio
async def test_live_proxy(isolated_gateway, monkeypatch):
    admin, schema = isolated_gateway
    settings = get_settings()
    tenant = uuid4()
    token = secrets.token_urlsafe(32)
    key = enforcer.budget_key(tenant)
    assert key == f"{settings.redis_key_prefix}budget:{tenant}"
    async with admin.begin() as owner:
        await owner.execute(text(f"SET LOCAL search_path TO {schema}"))
        await owner.execute(
            text("INSERT INTO tenants (id,name,slug) VALUES (:id,'fixture',:slug)"),
            {"id": tenant, "slug": str(tenant)},
        )
        await owner.execute(
            text("""
            INSERT INTO tenant_api_keys (id,tenant_id,key_prefix,key_hash,actor_id,actor_role)
            VALUES (:id,:tenant,'fixture',:digest,'demo','reader')
        """),
            {"id": uuid4(), "tenant": tenant, "digest": key_digest(token)},
        )
        await owner.execute(
            text("""
            INSERT INTO policies (id,tenant_id,name,cel_expression,effect)
            VALUES (:a,:tenant,'read','true','allow'),(:b,:tenant,'block',:block,'deny')
        """),
            {
                "a": uuid4(),
                "b": uuid4(),
                "tenant": tenant,
                "block": 'tool_name == "run_readonly_sql"',
            },
        )
    sandbox = runpy.run_path(
        str(Path(__file__).resolve().parents[2] / "mcp-sandbox" / "server.py")
    )["app"]
    gateway = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
        headers={"Authorization": f"Bearer {token}"},
    )
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        partial(httpx.AsyncClient, transport=httpx.ASGITransport(app=sandbox)),
    )
    body = {
        "tenant_id": str(tenant),
        "actor_id": "demo",
        "actor_role": "reader",
        "environment": "test",
        "tool_name": "get_customer_profile",
        "arguments": {"customer_id": "demo"},
        "estimated_cost_usd": 0.25,
    }
    async with redis_client() as cache, gateway:
        try:
            allowed = await gateway.post("/v1/mcp/invoke", json=body)
            assert allowed.status_code == 200, allowed.text
            assert allowed.json()["result"]["customer_id"] == "demo"
            assert allowed.json()["result"]["email"] == "<EMAIL_ADDRESS_1>"
            assert allowed.json()["pii_redaction"] == {
                "EMAIL_ADDRESS": 1,
                "PHONE_NUMBER": 1,
                "US_SSN": 1,
            }
            denied = await gateway.post(
                "/v1/mcp/invoke", json={**body, "tool_name": "run_readonly_sql"}
            )
            assert denied.status_code == 403
            assert int(await cache.hget(key, "spent")) == 250000
            async with db.tenant_session(tenant) as session:
                assert (
                    await session.scalar(
                        text("SELECT count(key_hash) FROM tenant_api_keys")
                    )
                    == 0
                )
                result = await session.execute(
                    text("SELECT * FROM audit_events ORDER BY seq")
                )
                chain = [dict(row) for row in result.mappings()]
            assert [str(row["id"]) for row in chain] == [
                r.json()["audit_event_id"] for r in (allowed, denied)
            ]
            assert [row["decision"] for row in chain] == ["allow", "deny"]
            assert verify_chain(
                chain, settings.hmac_signing_secret.get_secret_value().encode()
            )
            limits = settings.model_copy(
                update={"daily_budget_usd": 0.5, "requests_per_minute": 10}
            )
            monkeypatch.setattr(enforcer, "get_settings", lambda: limits)
            reservations = await asyncio.gather(
                *(enforcer.reserve(tenant, 0.25) for _ in range(4))
            )
            assert reservations.count("budget_exceeded") == 3
            assert int(await cache.hget(key, "spent")) == 500000
            accepted = next(
                r for r in reservations if isinstance(r, enforcer.Reservation)
            )
            await accepted.refund()
            assert int(await cache.hget(key, "spent")) == 250000
            await cache.delete(key)
            limits.requests_per_minute = 1
            attempts = await asyncio.gather(
                *(enforcer.reserve(tenant, 0) for _ in range(4))
            )
            # Crossing a UTC minute boundary can admit one request per window.
            assert attempts.count("rate_limit_exceeded") >= 2
            assert int(await cache.hget(key, "requests")) == 1
            assert await cache.ttl(key) > 0
        finally:
            await cache.delete(key)
