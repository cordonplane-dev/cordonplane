import asyncio
from pathlib import Path
from uuid import uuid4

import pytest
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.audit.hash_chain import verify_chain
from app.audit.writer import append_audit_event
from app.core import db
from app.core.config import get_settings
from app.policy.engine import evaluate_policies
from app.policy.repository import fetch_enabled_policies
from app.policy.schemas import EvaluationContext


def migrate_schema(connection):
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    revision = ScriptDirectory.from_config(config).get_revision(
        "0001_initial_rls_and_audit"
    )
    with Operations.context(MigrationContext.configure(connection)):
        revision.module.upgrade()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_policy_and_audit(require_database, monkeypatch):
    settings = get_settings()
    admin = create_async_engine(
        settings.database_admin_url.get_secret_value(), hide_parameters=True
    )
    app = create_async_engine(
        settings.database_url.get_secret_value(), hide_parameters=True
    )
    schema = "test_audit_" + uuid4().hex
    tenants = (uuid4(), uuid4())
    sessions = async_sessionmaker(app, expire_on_commit=False)
    monkeypatch.setattr(db, "session_factory", lambda: sessions)

    @event.listens_for(app.sync_engine, "begin")
    def scope_transaction(connection):
        connection.exec_driver_sql(f"SET LOCAL search_path TO {schema}")

    # Real concurrent commits need a disposable schema because audit rows are immutable.
    created = False
    try:
        async with admin.begin() as owner:
            await owner.execute(text(f"CREATE SCHEMA {schema}"))
            await owner.execute(text(f"GRANT USAGE ON SCHEMA {schema} TO cordon_app"))
            await owner.execute(text(f"SET LOCAL search_path TO {schema}"))
            await owner.execute(
                text("CREATE TABLE alembic_version (LIKE public.alembic_version)")
            )
            await owner.run_sync(migrate_schema)
            for tenant, effect in zip(tenants, ("allow", "deny"), strict=True):
                await owner.execute(
                    text(
                        "INSERT INTO tenants (id,name,slug) VALUES (:id,'test',:slug)"
                    ),
                    {"id": tenant, "slug": str(tenant)},
                )
                await owner.execute(
                    text("""
                    INSERT INTO policies (id, tenant_id, name, cel_expression, effect, enabled)
                    VALUES (:id,:tenant,'read',:expression,:effect,true),
                           (:disabled,:tenant,'disabled','true','deny',false)
                """),
                    {
                        "id": uuid4(),
                        "disabled": uuid4(),
                        "tenant": tenant,
                        "expression": 'tool_name == "read"',
                        "effect": effect,
                    },
                )
        created = True
        decisions = {}
        for tenant, expected in zip(tenants, ("allow", "deny"), strict=True):
            rules = await fetch_enabled_policies(tenant)
            assert len(rules) == 1
            context = EvaluationContext(
                tenant_id=tenant,
                actor_id="test",
                actor_role="reader",
                tool_name="read",
                arguments={},
                environment="test",
                estimated_cost_usd=0.0,
            )
            decision = evaluate_policies(rules, context)
            assert (
                decision.effect == expected
                and decision.matched_policy_id == rules[0].id
            )
            decisions[tenant] = decision.effect

        writes = await asyncio.gather(
            *(
                append_audit_event(
                    tenant,
                    actor_id="test",
                    tool_name="read",
                    decision=decisions[tenant],
                    payload={"request": i},
                )
                for tenant in tenants
                for i in range(4)
            ),
            return_exceptions=True,
        )
        for result in writes:
            if isinstance(result, BaseException):
                raise result
        for tenant in tenants:
            async with db.tenant_session(tenant) as session:
                assert await session.scalar(text("SELECT current_user")) == "cordon_app"
                assert await session.scalar(text("SELECT current_schema()")) == schema
                assert (
                    await session.scalars(
                        text("SELECT DISTINCT tenant_id FROM policies")
                    )
                ).all() == [tenant]
                rows = await session.execute(
                    text("SELECT * FROM audit_events ORDER BY seq")
                )
                chain = [dict(row) for row in rows.mappings()]
            assert [row["seq"] for row in chain] == [1, 2, 3, 4]
            assert all(row["tenant_id"] == tenant and row in writes for row in chain)
            assert verify_chain(
                chain, settings.hmac_signing_secret.get_secret_value().encode()
            )
    finally:
        try:
            await app.dispose()
            if created:
                async with admin.begin() as owner:
                    await owner.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        finally:
            await admin.dispose()
