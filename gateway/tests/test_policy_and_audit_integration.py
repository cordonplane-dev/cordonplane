import asyncio
from uuid import uuid4

import pytest
from sqlalchemy import text

from app.audit.hash_chain import verify_chain
from app.audit.writer import append_audit_event
from app.core import db
from app.core.config import get_settings
from app.policy.engine import evaluate_policies
from app.policy.repository import fetch_enabled_policies
from app.policy.schemas import EvaluationContext


@pytest.mark.integration
@pytest.mark.asyncio
async def test_policy_and_audit(isolated_gateway):
    admin, schema = isolated_gateway
    settings = get_settings()
    tenants = (uuid4(), uuid4())
    async with admin.begin() as owner:
        await owner.execute(text(f"SET LOCAL search_path TO {schema}"))
        for tenant, effect in zip(tenants, ("allow", "deny"), strict=True):
            await owner.execute(
                text("INSERT INTO tenants (id,name,slug) VALUES (:id,'test',:slug)"),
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
        assert decision.effect == expected and decision.matched_policy_id == rules[0].id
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
                await session.scalars(text("SELECT DISTINCT tenant_id FROM policies"))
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
