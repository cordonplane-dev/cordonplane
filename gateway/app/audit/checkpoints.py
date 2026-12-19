"""Tenant-scoped anchoring shared by the API and scheduled job."""

from uuid import UUID, uuid4

from sqlalchemy import text

from app.admin.schemas import AnchorRecord, AnchorStatus, Verification
from app.audit.anchors import (
    AnchorMismatch,
    AnchorSink,
    Checkpoint,
    DisabledSink,
    SinkUnavailable,
)
from app.audit.hash_chain import GENESIS_HASH, verify_chain
from app.core.db import tenant_session


class NoEvents(Exception):
    pass


async def receipts(tenant: UUID, limit: int, offset: int) -> list[AnchorRecord]:
    async with tenant_session(tenant) as session:
        rows = await session.execute(
            text("""
            SELECT * FROM audit_chain_anchors WHERE tenant_id=:tenant
            ORDER BY anchored_seq DESC,created_at DESC,id DESC LIMIT :limit OFFSET :offset
        """),
            {"tenant": tenant, "limit": limit, "offset": offset},
        )
        return [AnchorRecord.model_validate(dict(row)) for row in rows.mappings()]


async def inspect_chain(tenant: UUID, sink: AnchorSink) -> Verification:
    status: AnchorStatus = "not_anchored"
    external: Checkpoint | None = None
    if not isinstance(sink, DisabledSink):
        # Read storage before the event snapshot to avoid flagging concurrent appends.
        known = await receipts(tenant, 1, 0)
        try:
            external = await sink.read_latest_checkpoint(tenant)
            if known and (
                external is None or external.anchored_seq < known[0].anchored_seq
            ):
                status = "sink_unavailable"
        except AnchorMismatch:
            status = "mismatch"
        except SinkUnavailable:
            status = "sink_unavailable"
    async with tenant_session(tenant) as session:
        rows = await session.execute(
            text("SELECT * FROM audit_events WHERE tenant_id=:tenant ORDER BY seq"),
            {"tenant": tenant},
        )
        events = [dict(row) for row in rows.mappings()]
    if external is not None:
        if not events or events[-1]["seq"] < external.anchored_seq:
            status = "tail_truncated"
        elif not any(
            row["seq"] == external.anchored_seq
            and row["event_hash"] == external.chain_head_hash
            for row in events
        ):
            status = "mismatch"
        elif status != "sink_unavailable":
            status = "verified"
    intact = (not events or verify_chain(events, sink.key)) and status not in (
        "tail_truncated",
        "mismatch",
    )
    return Verification(
        status="valid" if intact else "tampered",
        verified=intact and status != "sink_unavailable",
        anchor_status=status,
        tail_truncation_detected=status == "tail_truncated",
        anchor_mismatch=status == "mismatch",
        event_count=len(events),
        chain_head_hash=events[-1]["event_hash"] if events else GENESIS_HASH,
    )


async def publish_head(tenant: UUID, sink: AnchorSink) -> AnchorRecord:
    if isinstance(sink, DisabledSink):
        raise SinkUnavailable
    report = await inspect_chain(tenant, sink)
    if report.anchor_status == "sink_unavailable":
        raise SinkUnavailable
    if not report.verified:
        raise AnchorMismatch
    if report.event_count == 0:
        raise NoEvents
    # A verified chain starts at one and is contiguous. Sign that exact snapshot.
    signed = sink.sign(tenant, report.event_count, report.chain_head_hash)
    stored = await sink.publish(signed)
    if (
        stored.anchored_seq != signed.anchored_seq
        or stored.chain_head_hash != signed.chain_head_hash
    ):
        raise AnchorMismatch
    params = {
        "id": uuid4(),
        "tenant": tenant,
        "seq": stored.anchored_seq,
        "head": stored.chain_head_hash,
        "signature": stored.checkpoint_signature,
        "backend": sink.settings.audit_anchor_backend,
        "ref": stored.ref,
        "created": stored.anchored_at,
    }
    async with tenant_session(tenant) as session:
        await session.execute(
            text("""
            INSERT INTO audit_chain_anchors
            (id,tenant_id,anchored_seq,chain_head_hash,checkpoint_signature,storage_backend,external_ref,status,created_at)
            VALUES (:id,:tenant,:seq,:head,:signature,:backend,:ref,'published',:created)
            ON CONFLICT (tenant_id,anchored_seq,storage_backend) DO NOTHING
        """),
            params,
        )
        result = await session.execute(
            text("""
            SELECT * FROM audit_chain_anchors WHERE tenant_id=:tenant
            AND anchored_seq=:seq AND storage_backend=:backend
        """),
            params,
        )
        receipt = AnchorRecord.model_validate(dict(result.mappings().one()))
        if receipt.checkpoint_signature != stored.checkpoint_signature:
            raise AnchorMismatch
        return receipt
