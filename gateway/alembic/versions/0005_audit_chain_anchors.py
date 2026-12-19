"""Append-only receipts for externally published tenant checkpoints."""

from alembic import op

revision = "0005_audit_chain_anchors"
down_revision = "0004_provider_vault"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE audit_chain_anchors (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            anchored_seq BIGINT NOT NULL CHECK (anchored_seq > 0),
            chain_head_hash TEXT NOT NULL CHECK (chain_head_hash ~ '^[0-9a-f]{64}$'),
            checkpoint_signature TEXT NOT NULL CHECK (checkpoint_signature ~ '^[0-9a-f]{64}$'),
            storage_backend TEXT NOT NULL CHECK (storage_backend IN ('local_file','s3_compatible')),
            external_ref TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status = 'published'),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, anchored_seq, storage_backend)
        )
    """)
    op.execute("ALTER TABLE audit_chain_anchors ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE audit_chain_anchors FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY tenant_isolation ON audit_chain_anchors FOR ALL TO cordon_app
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    """)
    op.execute("REVOKE ALL ON audit_chain_anchors FROM PUBLIC, cordon_app")
    op.execute("GRANT SELECT, INSERT ON audit_chain_anchors TO cordon_app")


def downgrade() -> None:
    op.execute("DROP TABLE audit_chain_anchors")
