from datetime import UTC, datetime
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.hash_chain import (
    GENESIS_HASH,
    canonical_json,
    event_hash,
    payload_sha256,
)
from app.audit.siem import schedule
from app.core.config import get_settings
from app.core.db import tenant_session
from app.middleware.auth import Principal, admin_actor

AuditDecision = Literal[
    "allow", "deny", "upstream_error", "hitl_hold", "hitl_approve", "hitl_reject"
]


async def mutation(
    session: AsyncSession, admin: Principal, action: str, identity: UUID
) -> None:
    await write_event(
        session,
        admin.tenant_id,
        actor_id=admin.actor_id,
        tool_name=action,
        decision="allow",
        payload={"id": identity},
    )


async def append_audit_event(
    tenant_id: UUID,
    *,
    actor_id: str,
    tool_name: str,
    decision: AuditDecision,
    payload: object,
    record_usage: bool = False,
) -> dict[str, object]:
    async with tenant_session(tenant_id) as session:
        return await write_event(
            session,
            tenant_id,
            actor_id=actor_id,
            tool_name=tool_name,
            decision=decision,
            payload=payload,
            record_usage=record_usage,
        )


async def write_event(
    session: AsyncSession,
    tenant_id: UUID,
    *,
    actor_id: str,
    tool_name: str,
    decision: AuditDecision,
    payload: object,
    record_usage: bool = False,
) -> dict[str, object]:
    secret = get_settings().hmac_signing_secret.get_secret_value().encode()
    digest = payload_sha256(payload)
    lock_key = int.from_bytes(sha256(tenant_id.bytes).digest()[:8], "big", signed=True)
    # Separate statements give the head read a fresh READ COMMITTED snapshot
    # after any preceding writer releases its transaction lock.
    await session.execute(
        text("SELECT pg_advisory_xact_lock(CAST(:key AS bigint))"),
        {"key": lock_key},
    )
    head = (
        await session.execute(
            text("""
        SELECT seq, event_hash FROM audit_events
        WHERE tenant_id = :tenant_id ORDER BY seq DESC LIMIT 1
    """),
            {"tenant_id": tenant_id},
        )
    ).first()
    event: dict[str, object] = {
        "id": uuid4(),
        "tenant_id": tenant_id,
        "seq": head.seq + 1 if head else 1,
        "actor_id": actor_id,
        "tool_name": tool_name,
        "decision": decision,
        "payload_sha256": digest,
        "prev_hash": head.event_hash if head else GENESIS_HASH,
        "created_at": datetime.now(UTC),
    }
    actor = admin_actor.get()
    if actor and actor.tenant_id == tenant_id and actor.actor_id == actor_id:
        event.update(
            actor_sub=actor.actor_id,
            actor_type=actor.actor_type,
            actor_role=actor.actor_role,
        )
    if record_usage:
        event["llm_usage"] = payload
    event["event_hash"] = event_hash(event, secret)
    result = await session.execute(
        text("""
        INSERT INTO audit_events
            (id, tenant_id, seq, actor_id, tool_name, decision, payload_sha256,
             prev_hash, event_hash, created_at, llm_usage, actor_sub, actor_type, actor_role)
        VALUES (:id, :tenant_id, :seq, :actor_id, :tool_name, :decision, :payload_sha256,
                :prev_hash, :event_hash, :created_at, CAST(:llm_usage AS jsonb),:actor_sub,:actor_type,:actor_role)
        RETURNING *
    """),
        {
            "actor_sub": None,
            "actor_type": None,
            "actor_role": None,
            **event,
            "llm_usage": canonical_json(payload).decode() if record_usage else None,
        },
    )
    stored = dict(result.mappings().one())
    schedule(session, tenant_id, stored)
    return stored
