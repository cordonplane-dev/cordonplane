import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from uuid import UUID

from sqlalchemy import text

from app.audit.writer import write_event
from app.core.db import tenant_session
from app.hitl.schemas import Approval, ApprovalError


async def create(approval: Approval) -> None:
    params = approval.model_dump()
    params["arguments_redacted"] = json.dumps(
        approval.arguments_redacted, allow_nan=False
    )
    async with tenant_session(approval.tenant_id) as session:
        await session.execute(
            text("""
            INSERT INTO hitl_approvals
                (id,tenant_id,request_id,actor_id,tool_name,payload_sha256,
                 arguments_redacted,reason,expires_at)
            VALUES (:id,:tenant_id,:request_id,:actor_id,:tool_name,:payload_sha256,
                    CAST(:arguments_redacted AS jsonb),:reason,:expires_at)
        """),
            params,
        )


@asynccontextmanager
async def locked(
    tenant_id: UUID, approval_id: UUID
) -> AsyncIterator[tuple[Approval, datetime]]:
    async with tenant_session(tenant_id) as session:
        row = (
            (
                await session.execute(
                    text("""
            SELECT * FROM hitl_approvals WHERE id=:id AND tenant_id=:tenant FOR UPDATE
        """),
                    {"id": approval_id, "tenant": tenant_id},
                )
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            raise ApprovalError("Approval unavailable")
        approval = Approval.model_validate(dict(row))
        original = approval.status
        now = (await session.execute(text("SELECT clock_timestamp()"))).scalar_one()
        yield approval, now
        if approval.status != original:
            await session.execute(
                text("""
                UPDATE hitl_approvals SET status=:status, reviewed_by=:reviewed_by,
                    review_note=:review_note, updated_at=clock_timestamp()
                WHERE id=:id AND tenant_id=:tenant_id
            """),
                approval.model_dump(),
            )
            if approval.status in {"approved", "rejected"} and approval.reviewed_by:
                await write_event(
                    session,
                    tenant_id,
                    actor_id=approval.reviewed_by,
                    tool_name=approval.tool_name,
                    decision="hitl_approve"
                    if approval.status == "approved"
                    else "hitl_reject",
                    payload={
                        "approval_id": approval.id,
                        "payload_sha256": approval.payload_sha256,
                    },
                )
