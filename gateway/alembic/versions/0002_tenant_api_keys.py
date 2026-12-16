"""Restrict credential resolution to a single transaction-local digest."""

from alembic import op

revision = "0002_tenant_api_keys"
down_revision = "0001_initial_rls_and_audit"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE tenant_api_keys (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            key_prefix TEXT NOT NULL,
            key_hash TEXT UNIQUE NOT NULL,
            actor_id TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            active BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute("ALTER TABLE tenant_api_keys ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_api_keys FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON tenant_api_keys FROM cordon_app")
    op.execute(
        "GRANT SELECT (key_hash,tenant_id,actor_id,actor_role,active) ON tenant_api_keys TO cordon_app"
    )
    op.execute("""
        CREATE POLICY resolve_active_key ON tenant_api_keys FOR SELECT TO cordon_app
        USING (active AND key_hash = NULLIF(current_setting('app.auth_digest', true), ''))
    """)


def downgrade() -> None:
    op.execute("DROP TABLE tenant_api_keys")
