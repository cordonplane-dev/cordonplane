from datetime import datetime
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException
from pydantic import AfterValidator, BaseModel, Field, SecretStr, model_validator
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin.router import Admin, Viewer
from app.audit.writer import write_event
from app.core.db import tenant_session
from app.llm.vault import ORIGINS, Provider, context, seal_bound
from app.middleware.auth import Principal
from app.policy.schemas import StrictModel

router = APIRouter(prefix="/v1/admin/providers", tags=["Administration"])


def valid_key(value: SecretStr) -> SecretStr:
    key = value.get_secret_value()
    if not key.isascii() or not key.isprintable() or " " in key:
        raise ValueError("Invalid credential")
    return value


Key = Annotated[
    SecretStr, Field(min_length=12, max_length=1024), AfterValidator(valid_key)
]


class ProviderInput(StrictModel):
    provider: Provider
    api_key: Key
    key_label: str = Field(default="default", pattern=r"^[a-zA-Z0-9_.-]{1,64}$")
    upstream_base_url: str | None = None

    @model_validator(mode="after")
    def validate_origin(self) -> "ProviderInput":
        if self.upstream_base_url not in (None, ORIGINS[self.provider]):
            raise ValueError("Invalid provider origin")
        if self.api_key.get_secret_value() in self.key_label:
            raise ValueError("Invalid label")
        return self


class ProviderPatch(StrictModel):
    api_key: Key | None = None
    is_active: bool | None = None

    @model_validator(mode="after")
    def changes(self) -> "ProviderPatch":
        if self.api_key is None and self.is_active is None:
            raise ValueError("Missing changes")
        return self


class ProviderView(BaseModel):
    id: UUID
    provider: Provider
    key_label: str
    key_last4: str
    upstream_base_url: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


async def audited(
    session: AsyncSession, admin: Principal, row: ProviderView, action: str
) -> ProviderView:
    await write_event(
        session,
        admin.tenant_id,
        actor_id=admin.actor_id,
        tool_name="provider_" + action,
        decision="allow",
        payload={
            "id": row.id,
            "provider": row.provider,
            "action": action,
            "active": row.is_active,
        },
    )
    return row


@router.get("")
async def providers(admin: Viewer) -> list[ProviderView]:
    async with tenant_session(admin.tenant_id) as session:
        rows = await session.execute(
            text(
                "SELECT id,provider,key_label,key_last4,upstream_base_url,is_active,created_at,updated_at FROM tenant_provider_credentials WHERE tenant_id=:tenant ORDER BY provider"
            ),
            {"tenant": admin.tenant_id},
        )
        return [ProviderView.model_validate(row) for row in rows.mappings()]


@router.post("", status_code=201)
async def configure(admin: Admin, body: ProviderInput) -> ProviderView:
    tenant = admin.tenant_id
    identity = uuid4()
    envelope = await seal_bound(context(tenant, body.provider), body.api_key)
    async with tenant_session(tenant) as session:
        rows = await session.execute(
            text("""
            INSERT INTO tenant_provider_credentials
            (id,tenant_id,provider,key_label,encrypted_api_key,wrapped_dek,kek_id,kek_version,key_nonce_or_version,key_last4,upstream_base_url)
            VALUES (:id,:tenant,:provider,:label,:sealed,:wrapped_dek,:kek_id,:kek_version,2,:suffix,:origin)
            ON CONFLICT (tenant_id,provider) DO UPDATE SET
                key_label=excluded.key_label, encrypted_api_key=excluded.encrypted_api_key,
                wrapped_dek=excluded.wrapped_dek,kek_id=excluded.kek_id,kek_version=excluded.kek_version,
                key_nonce_or_version=2,key_last4=excluded.key_last4,
                upstream_base_url=excluded.upstream_base_url,updated_at=CURRENT_TIMESTAMP
            RETURNING id,provider,key_label,key_last4,upstream_base_url,is_active,created_at,updated_at
        """),
            {
                "tenant": tenant,
                "id": identity,
                "provider": body.provider,
                "label": body.key_label,
                **envelope,
                "suffix": body.api_key.get_secret_value()[-4:],
                "origin": ORIGINS[body.provider],
            },
        )
        row = ProviderView.model_validate(rows.mappings().one())
        return await audited(
            session, admin, row, "create" if row.id == identity else "rotate"
        )


@router.patch("/{id}", responses={404: {"description": "Provider not found"}})
async def change(id: UUID, admin: Admin, body: ProviderPatch) -> ProviderView:
    tenant = admin.tenant_id
    async with tenant_session(tenant) as session:
        params: dict[str, object] = {"id": id, "tenant": tenant}
        provider = await session.scalar(
            text("""
            SELECT provider FROM tenant_provider_credentials WHERE id=:id AND tenant_id=:tenant FOR UPDATE
        """),
            params,
        )
        if provider is None:
            raise HTTPException(404, "Provider not found")
        params.update(
            active=body.is_active,
            sealed=None,
            wrapped_dek=None,
            kek_id=None,
            kek_version=None,
            suffix=body.api_key.get_secret_value()[-4:] if body.api_key else None,
        )
        if body.api_key:
            params.update(await seal_bound(context(tenant, provider), body.api_key))
        result = await session.execute(
            text("""
            UPDATE tenant_provider_credentials SET
                encrypted_api_key=COALESCE(:sealed,encrypted_api_key),
                wrapped_dek=COALESCE(:wrapped_dek,wrapped_dek),kek_id=COALESCE(:kek_id,kek_id),
                kek_version=COALESCE(:kek_version,kek_version),
                key_nonce_or_version=CASE WHEN CAST(:sealed AS bytea) IS NULL THEN key_nonce_or_version ELSE 2 END,
                key_last4=COALESCE(:suffix,key_last4),is_active=COALESCE(:active,is_active),
                updated_at=CURRENT_TIMESTAMP WHERE id=:id AND tenant_id=:tenant RETURNING id,provider,key_label,key_last4,upstream_base_url,is_active,created_at,updated_at
        """),
            params,
        )
        row = ProviderView.model_validate(result.mappings().one())
        return await audited(
            session, admin, row, "rotate" if body.api_key else "toggle"
        )


@router.delete(
    "/{id}", status_code=204, responses={404: {"description": "Provider not found"}}
)
async def remove(id: UUID, admin: Admin) -> None:
    async with tenant_session(admin.tenant_id) as session:
        rows = await session.execute(
            text("""
            DELETE FROM tenant_provider_credentials WHERE id=:id AND tenant_id=:tenant RETURNING id,provider,key_label,key_last4,upstream_base_url,is_active,created_at,updated_at
        """),
            {"id": id, "tenant": admin.tenant_id},
        )
        row = rows.mappings().one_or_none()
        if row is None:
            raise HTTPException(404, "Provider not found")
        await audited(session, admin, ProviderView.model_validate(row), "delete")
