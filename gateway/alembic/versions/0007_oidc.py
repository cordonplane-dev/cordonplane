"""Tenant-scoped OIDC configuration and authenticated audit attribution."""

from alembic import op

revision = "0007_oidc"
down_revision = "0006_siem_sinks"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE tenant_oidc_providers (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            issuer_url TEXT NOT NULL CHECK (issuer_url LIKE 'https://%'),
            audience TEXT NOT NULL,
            jwks_uri TEXT NOT NULL CHECK (jwks_uri LIKE 'https://%'),
            role_claim TEXT NOT NULL,
            role_mapping_json JSONB NOT NULL CHECK (jsonb_typeof(role_mapping_json)='object'),
            is_active BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (tenant_id,issuer_url)
        )
    """)
    op.execute("ALTER TABLE tenant_oidc_providers ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_oidc_providers FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY tenant_isolation ON tenant_oidc_providers FOR ALL TO cordon_app
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    """)
    op.execute("REVOKE ALL ON tenant_oidc_providers FROM PUBLIC, cordon_app")
    op.execute("""GRANT SELECT, INSERT, DELETE,
        UPDATE(issuer_url,audience,jwks_uri,role_claim,role_mapping_json,is_active,updated_at)
        ON tenant_oidc_providers TO cordon_app""")
    op.execute("""ALTER TABLE audit_events ADD COLUMN actor_sub TEXT,
        ADD COLUMN actor_type TEXT, ADD COLUMN actor_role TEXT""")


def downgrade() -> None:
    # Dropping signed actor fields would invalidate the chain.
    op.execute("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM audit_events WHERE actor_type IS NOT NULL) THEN
            RAISE EXCEPTION 'Cannot discard signed audit identities';
        END IF;
    END $$""")
    op.execute(
        "ALTER TABLE audit_events DROP COLUMN actor_sub, DROP COLUMN actor_type, DROP COLUMN actor_role"
    )
    op.execute("DROP TABLE tenant_oidc_providers")
