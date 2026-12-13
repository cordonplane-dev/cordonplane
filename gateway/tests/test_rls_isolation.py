import os
from uuid import uuid4

import pytest
from dotenv import dotenv_values
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError, DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import ENV_FILE, get_settings
from app.core.db import tenant_session

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

INSERT_AUDIT = text("""
    INSERT INTO audit_events
        (id, tenant_id, seq, actor_id, tool_name, decision, payload_sha256, prev_hash, event_hash)
    VALUES (:id, :tenant, 1, 'fixture', 'lookup', 'allow', 'payload', 'genesis', 'event')
""")


def require_database():
    url = os.environ.get("DATABASE_URL")
    if url is None:
        url = dotenv_values(ENV_FILE).get("DATABASE_URL")
    try:
        host = (make_url(url or "").host or "").lower()
    except (ArgumentError, ValueError):
        host = ""
    if not host or any(
        marker in host
        for marker in (
            "placeholder",
            "your_",
            "your-",
            "example.",
            ".invalid",
            "<",
        )
    ):
        pytest.skip("Live PostgreSQL URL missing or placeholder")


async def assert_immutable(connection, event_id, sqlstate):
    for operation in (
        "UPDATE audit_events SET decision = 'deny'",
        "DELETE FROM audit_events",
    ):
        with pytest.raises(DBAPIError) as error:
            async with connection.begin_nested():
                await connection.execute(
                    text(operation + " WHERE id = :id"), {"id": event_id}
                )
        assert error.value.orig.sqlstate == sqlstate
        if sqlstate == "P0001":
            assert "append-only" in str(error.value.orig)


async def assert_visible(connection, tenants, expected):
    for table in ("policies", "audit_events"):
        rows = await connection.scalars(
            text(f"SELECT tenant_id FROM {table} WHERE tenant_id IN (:a, :b)"),
            {"a": tenants[0], "b": tenants[1]},
        )
        assert rows.all() == expected


async def test_rls_isolation():
    require_database()
    settings = get_settings()
    admin = create_async_engine(
        settings.database_admin_url.get_secret_value(), hide_parameters=True
    )
    app = create_async_engine(
        settings.database_url.get_secret_value(), hide_parameters=True
    )
    tenants = (uuid4(), uuid4())
    try:
        async with admin.begin() as owner:
            assert await owner.scalar(text("SELECT current_user")) == "neondb_owner"
            for tenant in tenants:
                await owner.execute(
                    text(
                        "INSERT INTO tenants (id, name, slug) VALUES (:id, 'fixture', :slug)"
                    ),
                    {"id": tenant, "slug": f"test-{tenant}"},
                )
                await owner.execute(
                    text("""INSERT INTO policies (id, tenant_id, name, cel_expression, effect)
                            VALUES (:id, :tenant, 'fixture', 'true', 'allow')"""),
                    {"id": uuid4(), "tenant": tenant},
                )
        try:
            # Never commit synthetic audit records. Both roles exercise real rows
            # and roll back their own transactions without disabling the trigger.
            async with admin.connect() as owner:
                event_id = uuid4()
                await owner.execute(
                    INSERT_AUDIT, {"id": event_id, "tenant": tenants[0]}
                )
                await assert_immutable(owner, event_id, "P0001")

            async with app.connect() as conn:
                assert await conn.scalar(text("SELECT current_user")) == "cordon_app"
                sessions = async_sessionmaker(
                    conn, join_transaction_mode="create_savepoint"
                )
                for tenant in tenants:
                    async with tenant_session(tenant, factory=sessions) as session:
                        event_id = uuid4()
                        await session.execute(
                            INSERT_AUDIT, {"id": event_id, "tenant": tenant}
                        )
                        await assert_immutable(session, event_id, "42501")
                for tenant in tenants:
                    async with tenant_session(tenant, factory=sessions) as session:
                        await assert_visible(session, tenants, [tenant])
                        with pytest.raises(DBAPIError) as error:
                            async with session.begin_nested():
                                await session.execute(
                                    text(
                                        "UPDATE policies SET tenant_id = :other WHERE tenant_id = :id"
                                    ),
                                    {
                                        "other": next(
                                            t for t in tenants if t != tenant
                                        ),
                                        "id": tenant,
                                    },
                                )
                        assert error.value.orig.sqlstate == "42501"
                await conn.execute(text("RESET app.current_tenant_id"))
                await assert_visible(conn, tenants, [])
                await conn.rollback()
                await assert_visible(conn, tenants, [])
        finally:
            async with admin.begin() as owner:
                await owner.execute(
                    text("DELETE FROM tenants WHERE id IN (:a, :b)"),
                    {"a": tenants[0], "b": tenants[1]},
                )
    finally:
        await app.dispose()
        await admin.dispose()
