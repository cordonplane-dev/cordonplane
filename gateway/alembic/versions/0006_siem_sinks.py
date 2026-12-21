"""Tenant-owned signed SIEM webhook destinations."""

from alembic import op

revision = "0006_siem_sinks"
down_revision = "0005_audit_chain_anchors"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE tenant_siem_sinks (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
            endpoint_url TEXT NOT NULL CHECK (endpoint_url LIKE 'https://%'),
            encrypted_signing_secret BYTEA NOT NULL,
            secret_last4 TEXT NOT NULL CHECK (length(secret_last4)=4),
            is_active BOOLEAN NOT NULL DEFAULT true,
            last_delivery_status TEXT CHECK (last_delivery_status IN ('delivered','failed','timeout')),
            last_delivery_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute("CREATE INDEX siem_by_tenant ON tenant_siem_sinks(tenant_id,is_active)")
    op.execute("ALTER TABLE tenant_siem_sinks ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_siem_sinks FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY tenant_isolation ON tenant_siem_sinks FOR ALL TO cordon_app
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    """)
    op.execute("REVOKE ALL ON tenant_siem_sinks FROM PUBLIC, cordon_app")
    op.execute("""GRANT SELECT, INSERT, DELETE,
        UPDATE(name,endpoint_url,encrypted_signing_secret,secret_last4,is_active,
               last_delivery_status,last_delivery_at,updated_at)
        ON tenant_siem_sinks TO cordon_app""")


def downgrade() -> None:
    op.execute("DROP TABLE tenant_siem_sinks")
