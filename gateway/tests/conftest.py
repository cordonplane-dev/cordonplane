import os
from pathlib import Path
from uuid import uuid4

import pytest
import pytest_asyncio
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from dotenv import dotenv_values
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core import db
from app.core.config import ENV_FILE, get_settings

# TestClient enters the real lifespan. Ignore any developer OTLP endpoint.
os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"] = ""


@pytest.fixture
def require_database():
    url = os.environ.get("DATABASE_URL")
    if url is None:
        url = dotenv_values(ENV_FILE).get("DATABASE_URL")
    try:
        host = (make_url(url or "").host or "").lower()
    except (ArgumentError, ValueError):
        host = ""
    if not host or any(
        marker in host
        for marker in (
            "placeholder",
            "your_",
            "your-",
            "example.",
            ".invalid",
            "<",
        )
    ):
        pytest.skip("Live PostgreSQL URL missing or placeholder")


def migrate_schema(connection):
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)
    with Operations.context(MigrationContext.configure(connection)):
        for revision in reversed(list(scripts.walk_revisions())):
            revision.module.upgrade()


@pytest_asyncio.fixture
async def isolated_gateway(require_database, monkeypatch):
    settings = get_settings()
    admin = create_async_engine(
        settings.database_admin_url.get_secret_value(), hide_parameters=True
    )
    app = create_async_engine(
        settings.database_url.get_secret_value(), hide_parameters=True
    )
    schema = "test_audit_" + uuid4().hex
    sessions = async_sessionmaker(app, expire_on_commit=False)
    monkeypatch.setattr(db, "session_factory", lambda: sessions)

    @event.listens_for(app.sync_engine, "begin")
    def scope_transaction(connection):
        connection.exec_driver_sql(f"SET LOCAL search_path TO {schema}")

    # Real concurrent commits need a disposable schema because audit rows are immutable.
    created = False
    try:
        async with admin.begin() as owner:
            await owner.execute(text(f"CREATE SCHEMA {schema}"))
            await owner.execute(text(f"GRANT USAGE ON SCHEMA {schema} TO cordon_app"))
            await owner.execute(text(f"SET LOCAL search_path TO {schema}"))
            await owner.execute(
                text("CREATE TABLE alembic_version (LIKE public.alembic_version)")
            )
            await owner.run_sync(migrate_schema)
        created = True
        yield admin, schema
    finally:
        try:
            await app.dispose()
            if created:
                async with admin.begin() as owner:
                    await owner.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        finally:
            await admin.dispose()
