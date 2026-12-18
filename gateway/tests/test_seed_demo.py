from types import SimpleNamespace
from uuid import UUID

from pydantic import SecretStr
from scripts.seed_demo import seed
from sqlalchemy import create_engine, text

from app.middleware import auth
from app.policy.engine import evaluate_policies
from app.policy.schemas import EvaluationContext, PolicyRule


def test_demo_rerun_and_policy_decisions(monkeypatch):
    settings = SimpleNamespace(hmac_signing_secret=SecretStr("fixture"))
    monkeypatch.setattr(auth, "get_settings", lambda: settings)
    with create_engine("sqlite://").begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE tenants(id, name, slug UNIQUE, status DEFAULT 'active')"
        )
        conn.exec_driver_sql(
            "CREATE TABLE policies(id, tenant_id, name, cel_expression, effect, priority)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE tenant_api_keys(id,tenant_id,key_prefix,key_hash,actor_id,actor_role,active DEFAULT true)"
        )
        tenant, issued = seed(conn)
        conn.exec_driver_sql(
            "UPDATE tenant_api_keys SET active=false WHERE actor_role='admin'"
        )
        assert seed(conn) == (tenant, {})
        keys = conn.execute(
            text("SELECT actor_id,actor_role,key_hash,active FROM tenant_api_keys")
        ).all()
        assert len(keys) == 2
        assert set(keys) == {
            ("demo-admin", "admin", auth.key_digest(issued["Admin"]), 0),
            ("demo", "reader", auth.key_digest(issued["Agent"]), 1),
        }
        rows = conn.execute(
            text("SELECT id,name,cel_expression,effect,priority FROM policies")
        ).mappings()
        rules = [PolicyRule(**{**row, "id": UUID(row["id"])}) for row in rows]
        assert len(rules) == 4
        for tool, args, effect in [
            ("get_customer_profile", {"customer_id": "demo-001"}, "allow"),
            ("run_readonly_sql", {"query": "SELECT * FROM customers"}, "allow"),
            (
                "run_readonly_sql",
                {"query": "SELECT * FROM customers; DROP TABLE fixture"},
                "deny",
            ),
            ("send_external_webhook", {"url": "https://example.invalid/hook"}, "allow"),
            ("send_external_webhook", {"url": "https://other.invalid"}, "deny"),
        ]:
            context = EvaluationContext(
                tenant_id=UUID(tenant),
                actor_id="demo",
                actor_role="reader",
                tool_name=tool,
                arguments=args,
                environment="test",
                estimated_cost_usd=0.1,
            )
            assert evaluate_policies(rules, context).effect == effect
