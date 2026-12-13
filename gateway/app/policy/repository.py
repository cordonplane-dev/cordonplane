from uuid import UUID

from sqlalchemy import text

from app.core.db import tenant_session
from app.policy.schemas import PolicyRule


async def fetch_enabled_policies(tenant_id: UUID) -> list[PolicyRule]:
    async with tenant_session(tenant_id) as session:
        rows = await session.execute(
            text("""
            SELECT id, name, cel_expression, effect, priority, enabled
            FROM policies WHERE enabled AND tenant_id = :tenant_id
            ORDER BY priority, id
        """),
            {"tenant_id": tenant_id},
        )
        return [PolicyRule.model_validate(dict(row)) for row in rows.mappings()]
