"""In-process gateway fixture. SQLite models transactional storage, not PostgreSQL RLS."""

import json
import runpy
import sqlite3
from contextlib import ExitStack, asynccontextmanager
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

import httpx
from app.admin import router as admin
from app.audit import writer
from app.budget import enforcer
from app.core import db, redis
from app.core.config import Settings
from app.main import app
from app.middleware import auth
from app.proxy import client, router
from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parents[1]
TENANT = UUID(int=1)
ADMIN = {"X-API-Key": "fixture-admin"}
USER = {"X-API-Key": "fixture-reader"}
INVOKE = "/v1/mcp/invoke"

SCHEMA = """
CREATE TABLE tenant_oidc_providers(id UUIDTEXT PRIMARY KEY,tenant_id UUIDTEXT,issuer_url TEXT,
    audience TEXT,jwks_uri TEXT,role_claim TEXT,role_mapping_json JSONVAL,is_active BOOLVAL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,updated_at TEXT DEFAULT CURRENT_TIMESTAMP,UNIQUE(tenant_id,issuer_url));
CREATE TABLE tenants(id UUIDTEXT PRIMARY KEY,status TEXT);
CREATE TABLE audit_chain_anchors(id UUIDTEXT PRIMARY KEY,tenant_id UUIDTEXT,anchored_seq INTEGER,
    chain_head_hash TEXT,checkpoint_signature TEXT,storage_backend TEXT,external_ref TEXT,
    status TEXT,created_at DATETIMEVAL,UNIQUE(tenant_id,anchored_seq,storage_backend));
CREATE TABLE tenant_api_keys(tenant_id UUIDTEXT,key_hash TEXT,actor_id TEXT,actor_role TEXT,active BOOLVAL);
CREATE TABLE policies(id UUIDTEXT PRIMARY KEY,tenant_id UUIDTEXT,name TEXT,cel_expression TEXT,
    effect TEXT,priority INTEGER,enabled BOOLVAL);
CREATE TABLE audit_events(id UUIDTEXT PRIMARY KEY,tenant_id UUIDTEXT,seq INTEGER,actor_id TEXT,
    tool_name TEXT,decision TEXT,payload_sha256 TEXT,prev_hash TEXT,event_hash TEXT,
    created_at DATETIMEVAL,llm_usage JSONVAL,actor_sub TEXT,actor_type TEXT,actor_role TEXT,UNIQUE(tenant_id,seq));
CREATE TABLE hitl_approvals(id UUIDTEXT PRIMARY KEY,tenant_id UUIDTEXT,request_id TEXT,
    actor_id TEXT,tool_name TEXT,payload_sha256 TEXT,arguments_redacted JSONVAL,reason TEXT,
    status TEXT DEFAULT 'pending',reviewed_by TEXT,review_note TEXT,expires_at DATETIMEVAL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,updated_at TEXT);
"""


def invocation(tool, arguments, cost=0.1):
    return {
        "tenant_id": str(TENANT),
        "actor_id": "reader",
        "actor_role": "reader",
        "tool_name": tool,
        "arguments": arguments,
        "environment": "test",
        "estimated_cost_usd": cost,
    }


class LocalSessions:
    def __init__(self, engine):
        self.engine = engine

    @asynccontextmanager
    async def begin(self):
        with self.engine.begin() as connection:

            async def execute(statement, params=None):
                sql = (
                    str(statement)
                    .replace(" FOR UPDATE", "")
                    .replace("CAST(:mapping AS jsonb)", ":mapping")
                    .replace("CAST(:llm_usage AS jsonb)", ":llm_usage")
                    .replace(
                        "CAST(:arguments_redacted AS jsonb)", ":arguments_redacted"
                    )
                )
                if sql == "SELECT clock_timestamp()":
                    sql += ' AS "now [DATETIMEVAL]"'
                values = {
                    key: str(value)
                    if isinstance(value, UUID)
                    else value.isoformat()
                    if isinstance(value, datetime)
                    else value
                    for key, value in (params or {}).items()
                }
                return connection.execute(text(sql), values)

            async def scalar(statement, params=None):
                return (await execute(statement, params)).scalar()

            yield SimpleNamespace(execute=execute, scalar=scalar, info={})


def fixture_headers(index, role):
    suffix = f"-{index}" if index else ""
    return {"X-API-Key": f"fixture-{role}{suffix}"}


class LocalBudget:
    """Single-worker fixed-window stand-in for Redis EVAL."""

    def __init__(self):
        self.buckets = {}

    @property
    def requests(self):
        return sum(b[0] for b in self.buckets.values())

    @property
    def spent(self):
        return sum(b[1] for b in self.buckets.values())

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    async def eval(self, script, numkeys, key, *args):
        bucket = self.buckets.setdefault(key, [0, 0])
        if script == enforcer.REFUND:
            bucket[1] = max(0, bucket[1] - args[1])
            return 1
        assert script == enforcer.RESERVE
        cost, rpm, limit = args
        if bucket[0] >= rpm:
            return [-1, 0]
        if bucket[1] + cost > limit:
            return [-2, 0]
        bucket[0] += 1
        bucket[1] += cost
        return [1, 0]


@asynccontextmanager
async def offline_gateway(*, anchor_dir: Path | None = None, tenants=1):
    settings = Settings(
        _env_file=None,
        audit_anchor_backend="local_file" if anchor_dir else "none",
        audit_anchor_local_dir=anchor_dir or ROOT / ".audit-anchors",
        app_env="test",
        database_url="offline",
        database_admin_url="offline",
        redis_url="redis://localhost",
        redis_key_prefix="offline:",
        master_encryption_key="fixture",
        hmac_signing_secret="synthetic-only",
        pii_spacy_model="en_core_web_sm",
        mcp_upstream="http://127.0.0.1:8000",
        mcp_allowlist=("http://127.0.0.1:8000",),
        hitl_threshold_usd=10,
        requests_per_minute=60,
        daily_budget_usd=100,
    )
    sandbox = runpy.run_path(str(ROOT / "mcp-sandbox" / "server.py"))["app"]
    calls = []

    async def record(request):
        calls.append(request.url.path)

    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"detect_types": sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES},
    )
    budget = LocalBudget()
    with ExitStack() as stack:
        stack.callback(engine.dispose)
        stack.enter_context(
            patch.dict(
                sqlite3.converters,
                {
                    "UUIDTEXT": lambda v: UUID(v.decode()),
                    "BOOLVAL": lambda v: bool(int(v)),
                    "DATETIMEVAL": lambda v: datetime.fromisoformat(v.decode()),
                    "JSONVAL": json.loads,
                },
            )
        )
        for module in (admin, auth, writer, enforcer, redis, client, router):
            stack.enter_context(
                patch.object(module, "get_settings", return_value=settings)
            )
        stack.enter_context(
            patch.object(db, "session_factory", return_value=LocalSessions(engine))
        )
        stack.enter_context(patch.object(enforcer, "redis_client", return_value=budget))
        with engine.begin() as conn:
            raw = conn.connection.driver_connection
            raw.executescript(SCHEMA)
            raw.create_function("set_config", 3, lambda *args: None)
            raw.create_function("pg_advisory_xact_lock", 1, lambda key: None)
            raw.create_function(
                "clock_timestamp", 0, lambda: datetime.now(UTC).isoformat()
            )
            for index in range(tenants):
                tenant = str(UUID(int=index + 1))
                raw.execute("INSERT INTO tenants VALUES (?, 'active')", (tenant,))
                for role in ("reader", "admin"):
                    key = fixture_headers(index, role)["X-API-Key"]
                    raw.execute(
                        "INSERT INTO tenant_api_keys VALUES (?,?,?,?,1)",
                        (tenant, auth.key_digest(key), role, role),
                    )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway"
        ) as api:
            local_client = partial(
                httpx.AsyncClient,
                transport=httpx.ASGITransport(app=sandbox),
                event_hooks={"request": [record]},
            )
            stack.enter_context(
                patch.object(
                    client,
                    "httpx",
                    SimpleNamespace(
                        AsyncClient=local_client, URL=httpx.URL, Timeout=httpx.Timeout
                    ),
                )
            )
            yield api, calls, engine


async def seed_policies(api, index=0):
    for name, expression, effect in [
        ("Sandbox tools", "true", "allow"),
        (
            "Fixed read-only query",
            """tool_name == "run_readonly_sql" && arguments.query != "SELECT * FROM customers" """,
            "deny",
        ),
    ]:
        # Seed outside the admin API so setup audit events don't skew burst counts.
        async with db.tenant_session(UUID(int=index + 1)) as session:
            await session.execute(
                text("""INSERT INTO policies (id,tenant_id,name,cel_expression,effect,priority,enabled)
                        VALUES (:id,:tenant,:name,:expression,:effect,100,true)"""),
                {
                    "id": uuid4(),
                    "tenant": UUID(int=index + 1),
                    "name": name,
                    "expression": expression,
                    "effect": effect,
                },
            )
