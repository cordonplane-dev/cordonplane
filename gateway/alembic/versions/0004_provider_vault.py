"""Tenant-scoped provider envelopes and signed, non-secret usage metadata."""

from alembic import op

revision = "0004_provider_vault"
down_revision = "0003_hitl_approvals"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE tenant_provider_credentials (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            provider TEXT NOT NULL CHECK (provider IN ('openai','anthropic')),
            key_label TEXT NOT NULL,
            encrypted_api_key BYTEA NOT NULL,
            key_nonce_or_version SMALLINT NOT NULL CHECK (key_nonce_or_version = 1),
            key_last4 TEXT NOT NULL CHECK (length(key_last4) = 4),
            upstream_base_url TEXT NOT NULL,
            is_active BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, provider)
        )
    """)
    op.execute("ALTER TABLE tenant_provider_credentials ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_provider_credentials FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY tenant_isolation ON tenant_provider_credentials FOR ALL TO cordon_app
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    """)
    op.execute("REVOKE ALL ON tenant_provider_credentials FROM PUBLIC, cordon_app")
    op.execute("""
        GRANT SELECT, INSERT, DELETE, UPDATE (key_label, encrypted_api_key,
            key_nonce_or_version, key_last4, upstream_base_url, is_active, updated_at)
        ON tenant_provider_credentials TO cordon_app
    """)
    op.execute("ALTER TABLE audit_events ADD COLUMN llm_usage JSONB")


def downgrade() -> None:
    op.execute("ALTER TABLE audit_events DROP COLUMN llm_usage")
    op.execute("DROP TABLE tenant_provider_credentials")
