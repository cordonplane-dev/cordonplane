import json
from datetime import datetime
from typing import Annotated, Any
from uuid import UUID, uuid4

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.admin.router import Admin, Viewer
from app.audit.siem import validate_endpoint
from app.audit.writer import mutation
from app.auth.oidc import Role
from app.core.db import tenant_session

router = APIRouter(prefix="/v1/admin", tags=["Administration"])
Name = Annotated[str, StringConstraints(min_length=1, max_length=255, pattern=r"^\S+$")]
URL = Annotated[str, StringConstraints(max_length=2048, pattern=r"^https://")]
Mapping = Annotated[dict[Name, Role], Field(min_length=1, max_length=128)]


class Identity(BaseModel):
    tenant_id: UUID
    role: Role
    actor_type: str
    actor_sub: str


@router.get("/me")
async def me(admin: Viewer) -> Identity:
    return Identity.model_validate(
        {
            "tenant_id": admin.tenant_id,
            "role": admin.actor_role,
            "actor_type": admin.actor_type,
            "actor_sub": admin.actor_id,
        }
    )


class OIDCInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    issuer_url: URL
    audience: Name
    jwks_uri: URL
    role_claim: Name
    role_mapping_json: Mapping
    is_active: bool = True


def patch_schema(schema: dict[str, Any]) -> None:
    properties = OIDCInput.model_json_schema()["properties"]
    properties["is_active"].pop("default", None)
    schema.update(properties=properties, minProperties=1)


class OIDCPatch(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_extra=patch_schema)
    issuer_url: URL | None = None
    audience: Name | None = None
    jwks_uri: URL | None = None
    role_claim: Name | None = None
    role_mapping_json: Mapping | None = None
    is_active: bool | None = None


class OIDCProvider(OIDCInput):
    id: UUID
    tenant_id: UUID
    created_at: datetime
    updated_at: datetime


async def validate(body: OIDCInput | OIDCPatch) -> None:
    if isinstance(body, OIDCPatch) and (
        not body.model_fields_set
        or None in body.model_dump(exclude_unset=True).values()
    ):
        raise HTTPException(422, "Provide non-null changes")
    for url in (body.issuer_url, body.jwks_uri):
        if url is not None:
            try:
                await validate_endpoint(url)
            except (ValueError, httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
                raise HTTPException(422, "Public HTTPS endpoints required") from exc


@router.get("/oidc")
async def providers(admin: Admin) -> list[OIDCProvider]:
    async with tenant_session(admin.tenant_id) as session:
        rows = await session.execute(
            text(
                "SELECT * FROM tenant_oidc_providers WHERE tenant_id=:tenant ORDER BY issuer_url"
            ),
            {"tenant": admin.tenant_id},
        )
        return [OIDCProvider.model_validate(dict(row)) for row in rows.mappings()]


async def save(admin: Admin, id: UUID, body: OIDCInput | OIDCPatch) -> OIDCProvider:
    await validate(body)
    create = isinstance(body, OIDCInput)
    statement = (
        text("""
        INSERT INTO tenant_oidc_providers (id,tenant_id,issuer_url,audience,jwks_uri,role_claim,role_mapping_json,is_active)
        VALUES (:id,:tenant,:issuer_url,:audience,:jwks_uri,:role_claim,CAST(:mapping AS jsonb),:is_active)
        RETURNING *
    """)
        if create
        else text("""
        UPDATE tenant_oidc_providers SET issuer_url=COALESCE(:issuer_url,issuer_url),
            audience=COALESCE(:audience,audience),jwks_uri=COALESCE(:jwks_uri,jwks_uri),
            role_claim=COALESCE(:role_claim,role_claim),role_mapping_json=COALESCE(CAST(:mapping AS jsonb),role_mapping_json),
            is_active=COALESCE(:is_active,is_active),updated_at=CURRENT_TIMESTAMP
        WHERE tenant_id=:tenant AND id=:id RETURNING *
    """)
    )
    async with tenant_session(admin.tenant_id) as session:
        try:
            rows = await session.execute(
                statement,
                dict(
                    id=id,
                    tenant=admin.tenant_id,
                    **body.model_dump(),
                    mapping=json.dumps(body.role_mapping_json)
                    if body.role_mapping_json
                    else None,
                ),
            )
        except IntegrityError as exc:
            raise HTTPException(409, "Issuer already configured") from exc
        row = rows.mappings().one_or_none()
        if row is None:
            raise HTTPException(404, "Provider not found")
        await mutation(session, admin, "oidc_create" if create else "oidc_update", id)
        return OIDCProvider.model_validate(dict(row))


@router.post(
    "/oidc",
    status_code=201,
    responses={409: {"description": "Issuer already configured"}},
)
async def create_provider(admin: Admin, body: OIDCInput) -> OIDCProvider:
    return await save(admin, uuid4(), body)


@router.patch(
    "/oidc/{id}",
    responses={
        404: {"description": "Provider not found"},
        409: {"description": "Issuer already configured"},
    },
)
async def update_provider(admin: Admin, id: UUID, body: OIDCPatch) -> OIDCProvider:
    return await save(admin, id, body)


@router.delete(
    "/oidc/{id}",
    status_code=204,
    responses={404: {"description": "Provider not found"}},
)
async def delete_provider(admin: Admin, id: UUID) -> None:
    async with tenant_session(admin.tenant_id) as session:
        result = await session.scalar(
            text(
                "DELETE FROM tenant_oidc_providers WHERE tenant_id=:tenant AND id=:id RETURNING id"
            ),
            {"tenant": admin.tenant_id, "id": id},
        )
        if result is None:
            raise HTTPException(404, "Provider not found")
        await mutation(session, admin, "oidc_delete", id)
