import asyncio
from uuid import uuid4

import pytest
from sqlalchemy import text

from app.core.db import tenant_session
from app.hitl.schemas import ApprovalError
from app.hitl.service import HITLGateService
from app.policy.schemas import EvaluationContext, PolicyDecision


@pytest.mark.integration
@pytest.mark.asyncio
async def test_approval_isolation(isolated_gateway):
    # The shared fixture drops the disposable schema in its finally block.
    admin, schema = isolated_gateway
    a, b = uuid4(), uuid4()
    async with admin.begin() as owner:
        await owner.execute(text(f"SET LOCAL search_path TO {schema}"))
        for tenant in (a, b):
            await owner.execute(
                text("INSERT INTO tenants(id,name,slug) VALUES (:id,'test',:slug)"),
                {"id": tenant, "slug": str(tenant)},
            )
    context = EvaluationContext(
        tenant_id=b,
        actor_id="demo",
        actor_role="reader",
        environment="test",
        tool_name="send_external_webhook",
        arguments={"email": "alex@example.com"},
        estimated_cost_usd=1,
    )
    gate = HITLGateService()
    hold = await gate.check(
        context, PolicyDecision(effect="allow", reason="test", evaluated_count=1)
    )
    identity = hold.approval_id
    async with tenant_session(a) as session:
        assert await session.scalar(text("SELECT current_user")) == "cordon_app"
        assert await session.scalar(text("SELECT count(*) FROM hitl_approvals")) == 0
        changed = await session.scalar(
            text(
                "UPDATE hitl_approvals SET status='approved' WHERE id=:id RETURNING id"
            ),
            {"id": identity},
        )
        assert changed is None
    with pytest.raises(ApprovalError):
        await gate.approve(a, identity, "wrong-tenant")
    approved = await gate.approve(b, identity, "reviewer")
    assert approved.arguments_redacted == {"email": "<EMAIL_ADDRESS_1>"}
    results = await asyncio.gather(
        gate.consume(context, identity),
        gate.consume(context, identity),
        return_exceptions=True,
    )
    assert sum(isinstance(result, ApprovalError) for result in results) == 1
    assert sum(getattr(result, "status", None) == "consumed" for result in results) == 1
