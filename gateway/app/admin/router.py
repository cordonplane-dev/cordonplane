from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ValidationError
from sqlalchemy import text

from app.admin.schemas import (
    AnchorRecord,
    AuditEvent,
    PolicyInput,
    PolicyPatch,
    Review,
    Verification,
)
from app.audit.anchors import AnchorMismatch, DisabledSink, SinkUnavailable, anchor_sink
from app.audit.checkpoints import NoEvents, inspect_chain, publish_head, receipts
from app.core.config import get_settings
from app.core.db import tenant_session
from app.core.metrics import hitl
from app.hitl.schemas import Approval, ApprovalError, Status
from app.hitl.service import HITLGateService
from app.middleware.auth import Principal
from app.policy.schemas import PolicyRule

router = APIRouter(prefix="/v1/admin", tags=["Administration"])


def require_admin(request: Request) -> Principal:
    principal: Principal = request.state.principal
    if principal.actor_role != "admin":
        raise HTTPException(403, "Administrator role required")
    return principal


Admin = Annotated[Principal, Depends(require_admin)]


@router.get("/policies")
async def policies(admin: Admin) -> list[PolicyRule]:
    async with tenant_session(admin.tenant_id) as session:
        rows = await session.execute(
            text("""
            SELECT id,name,cel_expression,effect,priority,enabled FROM policies
            WHERE tenant_id=:tenant ORDER BY priority,id
        """),
            {"tenant": admin.tenant_id},
        )
        return [PolicyRule.model_validate(dict(row)) for row in rows.mappings()]


@router.post("/policies", status_code=201)
async def create_policy(admin: Admin, body: PolicyInput) -> PolicyRule:
    rule = PolicyRule(id=uuid4(), **body.model_dump())
    async with tenant_session(admin.tenant_id) as session:
        await session.execute(
            text("""
            INSERT INTO policies (id,tenant_id,name,cel_expression,effect,priority,enabled)
            VALUES (:id,:tenant,:name,:cel_expression,:effect,:priority,:enabled)
        """),
            {"tenant": admin.tenant_id, **rule.model_dump()},
        )
    return rule


@router.patch("/policies/{policy_id}")
async def update_policy(admin: Admin, policy_id: UUID, body: PolicyPatch) -> PolicyRule:
    async with tenant_session(admin.tenant_id) as session:
        params = {"id": policy_id, "tenant": admin.tenant_id}
        current = (
            (
                await session.execute(
                    text("""
            SELECT name,cel_expression,effect,priority,enabled FROM policies
            WHERE tenant_id=:tenant AND id=:id FOR UPDATE
        """),
                    params,
                )
            )
            .mappings()
            .one_or_none()
        )
        if current is None:
            raise HTTPException(404, "Policy unavailable")
        try:
            policy = PolicyInput.model_validate(
                {**current, **body.model_dump(exclude_unset=True)}
            )
        except ValidationError as exc:
            raise HTTPException(422, "Invalid policy") from exc
        await session.execute(
            text("""
            UPDATE policies SET name=:name,cel_expression=:cel_expression,effect=:effect,
                priority=:priority,enabled=:enabled WHERE tenant_id=:tenant AND id=:id
        """),
            {**params, **policy.model_dump()},
        )
    return PolicyRule(id=policy_id, **policy.model_dump())


@router.delete("/policies/{policy_id}", status_code=204)
async def delete_policy(admin: Admin, policy_id: UUID) -> None:
    async with tenant_session(admin.tenant_id) as session:
        removed = await session.scalar(
            text(
                "DELETE FROM policies WHERE tenant_id=:tenant AND id=:id RETURNING id"
            ),
            {"id": policy_id, "tenant": admin.tenant_id},
        )
        if removed is None:
            raise HTTPException(404, "Policy unavailable")


@router.get("/audit")
async def audit_log(
    admin: Admin,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AuditEvent]:
    async with tenant_session(admin.tenant_id) as session:
        rows = await session.execute(
            text("""
            SELECT * FROM audit_events WHERE tenant_id=:tenant ORDER BY seq DESC LIMIT :limit OFFSET :offset
        """),
            {"tenant": admin.tenant_id, "limit": limit, "offset": offset},
        )
        return [AuditEvent.model_validate(dict(row)) for row in rows.mappings()]


@router.post("/audit/verify")
async def verify_audit(admin: Admin) -> Verification:
    return await inspect_chain(admin.tenant_id, anchor_sink(get_settings()))


@router.post(
    "/audit/anchor",
    responses={409: {"description": "Anchoring disabled, empty or inconsistent chain"}},
)
async def anchor_audit(admin: Admin) -> AnchorRecord:
    sink = anchor_sink(get_settings())
    if isinstance(sink, DisabledSink):
        raise HTTPException(409, "Audit anchoring is disabled")
    try:
        return await publish_head(admin.tenant_id, sink)
    except NoEvents as exc:
        raise HTTPException(409, "No audit events yet") from exc
    except AnchorMismatch as exc:
        raise HTTPException(409, "Audit integrity check failed") from exc
    except SinkUnavailable as exc:
        raise HTTPException(503, "Anchor storage unavailable") from exc


@router.get("/audit/anchors")
async def audit_anchors(
    admin: Admin,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AnchorRecord]:
    return await receipts(admin.tenant_id, limit, offset)


@router.get("/hitl")
async def approvals(admin: Admin, status: Status | None = None) -> list[Approval]:
    async with tenant_session(admin.tenant_id) as session:
        expired = await session.execute(
            text("""
            UPDATE hitl_approvals SET status='expired',updated_at=clock_timestamp()
            WHERE tenant_id=:tenant AND status IN ('pending','approved') AND expires_at<=clock_timestamp()
        """),
            {"tenant": admin.tenant_id},
        )
        rows = await session.execute(
            text("""
            SELECT * FROM hitl_approvals WHERE tenant_id=:tenant
            AND (CAST(:status AS text) IS NULL OR status=:status) ORDER BY created_at DESC
        """),
            {"tenant": admin.tenant_id, "status": status},
        )
        results = [Approval.model_validate(dict(row)) for row in rows.mappings()]
    hitl("expired", getattr(expired, "rowcount", 0))
    return results


@router.post("/hitl/{approval_id}/approve")
async def approve(
    admin: Admin, approval_id: UUID, body: Review | None = None
) -> Approval:
    try:
        return await HITLGateService().approve(
            admin.tenant_id,
            approval_id,
            admin.actor_id,
            body.review_note if body else None,
        )
    except ApprovalError as exc:
        raise HTTPException(409, "Approval unavailable or already decided") from exc


@router.post("/hitl/{approval_id}/reject")
async def reject(
    admin: Admin, approval_id: UUID, body: Review | None = None
) -> Approval:
    try:
        return await HITLGateService().reject(
            admin.tenant_id,
            approval_id,
            admin.actor_id,
            body.review_note if body else None,
        )
    except ApprovalError as exc:
        raise HTTPException(409, "Approval unavailable or already decided") from exc
