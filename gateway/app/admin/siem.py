from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

import httpx
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import text

from app.admin.providers import Key
from app.admin.router import Admin, Viewer
from app.audit.hash_chain import canonical_json
from app.audit.siem import Delivery, ExportEvent, binding, send, validate_endpoint
from app.audit.writer import mutation
from app.core.db import tenant_session
from app.llm.vault import seal_bound
from app.policy.schemas import StrictModel

router = APIRouter(prefix="/v1/admin", tags=["Administration"])
Name = Annotated[
    str, Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9 _.-]*$")
]
Endpoint = Annotated[str, Field(max_length=2048)]


class SinkCreate(StrictModel):
    name: Name
    endpoint_url: Endpoint
    signing_secret: Key
    is_active: bool = True


class SinkPatch(StrictModel):
    name: Name | None = None
    endpoint_url: Endpoint | None = None
    signing_secret: Key | None = None
    is_active: bool | None = None


class SinkView(BaseModel):
    id: UUID
    name: str
    endpoint_url: str
    secret_last4: str
    is_active: bool
    last_delivery_status: str | None
    last_delivery_at: datetime | None
    created_at: datetime
    updated_at: datetime


async def values(
    body: SinkCreate | SinkPatch, tenant: UUID, identity: UUID
) -> dict[str, object]:
    if body.endpoint_url is not None:
        try:
            await validate_endpoint(body.endpoint_url)
        except (ValueError, httpx.HTTPError, httpx.InvalidURL, TimeoutError, OSError):
            raise HTTPException(
                422,
                "Use a public HTTPS endpoint without credentials, query or fragment. Private and unresolved hosts are blocked.",
            ) from None
    params: dict[str, object] = {
        "id": identity,
        "tenant": tenant,
        "name": body.name,
        "url": body.endpoint_url,
        "active": body.is_active,
        "sealed": None,
        "wrapped_dek": None,
        "kek_id": None,
        "kek_version": None,
        "suffix": None,
    }
    if body.signing_secret:
        raw = body.signing_secret.get_secret_value()
        if raw in (body.name or "") or raw in (body.endpoint_url or ""):
            raise HTTPException(
                422, "Keep the signing credential separate from public fields."
            )
        params.update(
            **await seal_bound(binding(tenant, identity), body.signing_secret),
            suffix=raw[-4:],
        )
    return params


@router.get("/siem")
async def sinks(admin: Viewer) -> list[SinkView]:
    async with tenant_session(admin.tenant_id) as session:
        rows = await session.execute(
            text(
                "SELECT id,name,endpoint_url,secret_last4,is_active,last_delivery_status,last_delivery_at,created_at,updated_at FROM tenant_siem_sinks WHERE tenant_id=:tenant ORDER BY created_at,id"
            ),
            {"tenant": admin.tenant_id},
        )
        return [SinkView.model_validate(r) for r in rows.mappings()]


@router.post("/siem", status_code=201)
async def create_sink(admin: Admin, body: SinkCreate) -> SinkView:
    params = await values(body, admin.tenant_id, uuid4())
    async with tenant_session(admin.tenant_id) as session:
        rows = await session.execute(
            text("""
          INSERT INTO tenant_siem_sinks (id,tenant_id,name,endpoint_url,encrypted_signing_secret,wrapped_dek,kek_id,kek_version,secret_last4,is_active)
          VALUES (:id,:tenant,:name,:url,:sealed,:wrapped_dek,:kek_id,:kek_version,:suffix,:active) RETURNING id,name,endpoint_url,secret_last4,is_active,last_delivery_status,last_delivery_at,created_at,updated_at
        """),
            params,
        )
        view = SinkView.model_validate(rows.mappings().one())
        await mutation(session, admin, "siem_create", view.id)
        return view


@router.patch("/siem/{id}", responses={404: {"description": "Sink not found"}})
async def change_sink(admin: Admin, id: UUID, body: SinkPatch) -> SinkView:
    if not body.model_dump(exclude_none=True):
        raise HTTPException(422, "Missing changes")
    params = await values(body, admin.tenant_id, id)
    async with tenant_session(admin.tenant_id) as session:
        rows = await session.execute(
            text("""
          UPDATE tenant_siem_sinks SET name=COALESCE(:name,name),endpoint_url=COALESCE(:url,endpoint_url),
            is_active=COALESCE(:active,is_active),encrypted_signing_secret=COALESCE(:sealed,encrypted_signing_secret),
            wrapped_dek=COALESCE(:wrapped_dek,wrapped_dek),kek_id=COALESCE(:kek_id,kek_id),
            kek_version=COALESCE(:kek_version,kek_version),secret_last4=COALESCE(:suffix,secret_last4),updated_at=CURRENT_TIMESTAMP
          WHERE tenant_id=:tenant AND id=:id RETURNING id,name,endpoint_url,secret_last4,is_active,last_delivery_status,last_delivery_at,created_at,updated_at
        """),
            params,
        )
        row = rows.mappings().one_or_none()
        if row is None:
            raise HTTPException(404, "Sink not found")
        await mutation(session, admin, "siem_update", id)
        return SinkView.model_validate(row)


@router.delete(
    "/siem/{id}", status_code=204, responses={404: {"description": "Sink not found"}}
)
async def delete_sink(admin: Admin, id: UUID) -> None:
    async with tenant_session(admin.tenant_id) as session:
        result = await session.scalar(
            text(
                "DELETE FROM tenant_siem_sinks WHERE tenant_id=:tenant AND id=:id RETURNING id"
            ),
            {"tenant": admin.tenant_id, "id": id},
        )
        if result is None:
            raise HTTPException(404, "Sink not found")
        await mutation(session, admin, "siem_delete", id)


@router.post("/siem/{id}/test", responses={404: {"description": "Sink not found"}})
async def test_sink(admin: Admin, id: UUID) -> Delivery:
    """Sign Unix timestamp, a period, and the exact JSON bytes using HMAC-SHA256."""
    async with tenant_session(admin.tenant_id) as session:
        rows = await session.execute(
            text("""
          SELECT id,endpoint_url,encrypted_signing_secret AS sealed,wrapped_dek,kek_id,kek_version,updated_at FROM tenant_siem_sinks
          WHERE tenant_id=:tenant AND id=:id
        """),
            {"tenant": admin.tenant_id, "id": id},
        )
        sink = rows.mappings().one_or_none()
        if sink is None:
            raise HTTPException(404, "Sink not found")
        await mutation(session, admin, "siem_test", id)
    return await send(
        admin.tenant_id,
        dict(sink),
        canonical_json(
            {"type": "siem.test", "id": uuid4(), "created_at": datetime.now(UTC)}
        ),
    )


Sequence = Annotated[int, Query(ge=1, le=9223372036854775807)]


@router.get(
    "/audit/export",
    response_class=StreamingResponse,
    responses={
        200: {
            "description": "Ascending, inclusive NDJSON. Free-form fields omitted.",
            "content": {"application/x-ndjson": {"schema": {"type": "string"}}},
        }
    },
)
async def export_audit(
    admin: Viewer,
    format: Literal["ndjson"] = "ndjson",
    from_seq: Sequence = 1,
    to_seq: Sequence = 9223372036854775807,
    limit: Annotated[int, Query(ge=1, le=10000)] = 1000,
) -> StreamingResponse:
    if to_seq < from_seq:
        raise HTTPException(422, "Invalid sequence range")

    async def stream() -> AsyncIterator[bytes]:
        cursor = from_seq
        remaining = limit
        while remaining and cursor <= to_seq:
            size = min(remaining, 200)
            async with tenant_session(admin.tenant_id) as session:
                result = await session.execute(
                    text("""
                    SELECT id,tenant_id,seq,created_at,decision,payload_sha256,event_hash,prev_hash
                    FROM audit_events WHERE tenant_id=:tenant AND seq BETWEEN :lo AND :hi
                    ORDER BY seq LIMIT :size
                """),
                    {
                        "tenant": admin.tenant_id,
                        "lo": cursor,
                        "hi": to_seq,
                        "size": size,
                    },
                )
                page = [ExportEvent.model_validate(r) for r in result.mappings()]
            for event in page:
                yield event.model_dump_json().encode() + b"\n"
                cursor = event.seq + 1
                remaining -= 1
            if len(page) < size:
                break

    return StreamingResponse(
        stream(),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="audit.ndjson"'},
    )
