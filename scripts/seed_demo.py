"""Provision acme-demo in a migrated development database."""

import asyncio
import secrets
import sys
from pathlib import Path
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))

from app.core.config import get_settings
from app.middleware.auth import key_digest
from app.policy.engine import validate_expression

READ = 'has(arguments.query) && arguments.query == "SELECT * FROM customers"'
READER = 'actor_role == "reader"'
POLICIES = (
    ("Block non-demo SQL", "deny", 10, f'tool_name == "run_readonly_sql" && !({READ})'),
    (
        "Read demo customers",
        "allow",
        20,
        f'{READER} && tool_name == "run_readonly_sql" && {READ}',
    ),
    (
        "Read demo profile",
        "allow",
        30,
        f'{READER} && tool_name == "get_customer_profile"',
    ),
    # The proxy's HITL gate holds permitted webhooks before execution.
    (
        "Review demo webhook",
        "allow",
        40,
        f'{READER} && tool_name == "send_external_webhook" && arguments.url == "https://example.invalid/hook"',
    ),
)


def seed(conn: Connection) -> tuple[str, dict[str, str]]:
    conn.execute(
        text("""INSERT INTO tenants (id, name, slug) VALUES (:id, 'Acme Demo', 'acme-demo')
                ON CONFLICT (slug) DO NOTHING"""),
        {"id": str(uuid4())},
    )
    # Serialize concurrent seeders before checking for existing policies and keys.
    query = "SELECT id FROM tenants WHERE slug = 'acme-demo' AND status = 'active'"
    if conn.dialect.name == "postgresql":
        query += " FOR UPDATE"
    tenant = str(conn.execute(text(query)).scalar_one())
    params = {"tenant": tenant}
    if conn.dialect.name == "postgresql":
        conn.execute(
            text("SELECT set_config('app.current_tenant_id', :tenant, true)"), params
        )
    names = set(
        conn.scalars(text("SELECT name FROM policies WHERE tenant_id=:tenant"), params)
    )
    for name, effect, priority, expression in POLICIES:
        validate_expression(expression)
        if name not in names:
            conn.execute(
                text("""INSERT INTO policies (id, tenant_id, name, cel_expression, effect, priority)
                        VALUES (:id, :tenant, :name, :expression, :effect, :priority)"""),
                {
                    **params,
                    "id": str(uuid4()),
                    "name": name,
                    "expression": expression,
                    "priority": priority,
                    "effect": effect,
                },
            )

    actors = set(
        conn.scalars(
            text("SELECT actor_id FROM tenant_api_keys WHERE tenant_id=:tenant"), params
        )
    )
    issued = {}
    for actor, role, label in (
        ("demo-admin", "admin", "Admin"),
        ("demo", "reader", "Agent"),
    ):
        if actor in actors:  # Never replace a revoked key on rerun.
            continue
        token = secrets.token_urlsafe(32)
        digest = key_digest(token)
        conn.execute(
            text("""INSERT INTO tenant_api_keys
                    (id, tenant_id, key_prefix, key_hash, actor_id, actor_role)
                    VALUES (:id, :tenant, :prefix, :digest, :actor, :role)"""),
            {
                **params,
                "id": str(uuid4()),
                "prefix": digest[:10],
                "digest": digest,
                "actor": actor,
                "role": role,
            },
        )
        issued[label] = token
    return tenant, issued


async def main() -> None:
    settings = get_settings()
    if settings.app_env != "development":
        raise SystemExit("Seeding requires APP_ENV=development.")
    engine = create_async_engine(
        settings.database_admin_url.get_secret_value(), hide_parameters=True
    )
    try:
        async with engine.begin() as conn:
            tenant, issued = await conn.run_sync(seed)
        print(f"acme-demo tenant_id={tenant}")
        for label, token in issued.items():
            print(f"{label} API key (shown once) = {token}")
        if not issued:
            print("No new keys issued.")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as exc:  # noqa: BLE001 - Keep connection details out of CLI errors.
        raise SystemExit(
            f"Demo setup failed ({type(exc).__name__}). Check development settings, "
            "migrations, tenant status and database owner privileges."
        ) from None
