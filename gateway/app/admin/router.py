import logging
from collections.abc import Callable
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
from app.audit.writer import mutation
from app.auth.oidc import RANK, Role
from app.core.config import get_settings
from app.core.db import tenant_session
from app.core.metrics import hitl
from app.hitl.schemas import Approval, ApprovalError, Status
from app.hitl.service import HITLGateService
from app.middleware.auth import Principal
from app.policy.schemas import PolicyRule

router = APIRouter(prefix="/v1/admin", tags=["Administration"])


def require_role(minimum: Role) -> Callable[[Request], Principal]:
    def check(request: Request) -> Principal:
        principal: Principal = request.state.principal
        if (
            principal.actor_type == "api_key"
            and principal.actor_role != "admin"
            or RANK.get(principal.actor_role, 0) < RANK[minimum]
        ):
            raise HTTPException(403, "Insufficient privileges")
        return principal

    return check


Admin = Annotated[Principal, Depends(require_role("admin"))]
Operator = Annotated[Principal, Depends(require_role("operator"))]
Viewer = Annotated[Principal, Depends(require_role("viewer"))]


@router.get("/policies")
async def policies(admin: Viewer) -> list[PolicyRule]:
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
        await mutation(session, admin, "policy_create", rule.id)
    return rule


@router.patch(
    "/policies/{policy_id}", responses={404: {"description": "Policy unavailable"}}
)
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
        await mutation(session, admin, "policy_update", policy_id)
    return PolicyRule(id=policy_id, **policy.model_dump())


@router.delete(
    "/policies/{policy_id}",
    status_code=204,
    responses={404: {"description": "Policy unavailable"}},
)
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
        await mutation(session, admin, "policy_delete", policy_id)


@router.get("/audit")
async def audit_log(
    admin: Viewer,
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
        receipt = await publish_head(admin.tenant_id, sink)
        # A new chain entry here would invalidate idempotent publication of the same head.
        logging.getLogger("cordonplane.audit").info(
            "Published audit anchor seq=%d actor_sub=%r actor_type=%s actor_role=%s",
            receipt.anchored_seq,
            admin.actor_id,
            admin.actor_type,
            admin.actor_role,
        )
        return receipt
    except NoEvents as exc:
        raise HTTPException(409, "No audit events yet") from exc
    except AnchorMismatch as exc:
        raise HTTPException(409, "Audit integrity check failed") from exc
    except SinkUnavailable as exc:
        raise HTTPException(503, "Anchor storage unavailable") from exc


@router.get("/audit/anchors")
async def audit_anchors(
    admin: Viewer,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AnchorRecord]:
    return await receipts(admin.tenant_id, limit, offset)


@router.get("/hitl")
async def approvals(admin: Viewer, status: Status | None = None) -> list[Approval]:
    async with tenant_session(admin.tenant_id) as session:
        if admin.actor_role != "admin":
            # Read-only callers see effective expiry without writing review state.
            rows = await session.execute(
                text("""
                SELECT *, (status IN ('pending','approved') AND expires_at<=clock_timestamp()) AS elapsed
                FROM hitl_approvals WHERE tenant_id=:tenant ORDER BY created_at DESC
            """),
                {"tenant": admin.tenant_id},
            )
            result = []
            for row in rows.mappings():
                item = dict(row)
                if item.pop("elapsed"):
                    item["status"] = "expired"
                if status is None or item["status"] == status:
                    result.append(Approval.model_validate(item))
            return result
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


@router.post(
    "/hitl/{approval_id}/approve",
    responses={409: {"description": "Approval unavailable or already decided"}},
)
async def approve(
    admin: Operator, approval_id: UUID, body: Review | None = None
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


@router.post(
    "/hitl/{approval_id}/reject",
    responses={409: {"description": "Approval unavailable or already decided"}},
)
async def reject(
    admin: Operator, approval_id: UUID, body: Review | None = None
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
