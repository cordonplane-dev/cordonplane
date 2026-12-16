"""Tenant-scoped human approval requests."""

from alembic import op

revision = "0003_hitl_approvals"
down_revision = "0002_tenant_api_keys"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE hitl_approvals (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            request_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL,
            arguments_redacted JSONB NOT NULL,
            reason TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending','approved','rejected','expired','consumed')),
            reviewed_by TEXT,
            review_note TEXT,
            expires_at TIMESTAMPTZ NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute("ALTER TABLE hitl_approvals ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE hitl_approvals FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY tenant_isolation ON hitl_approvals
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    """)
    op.execute("REVOKE ALL ON hitl_approvals FROM cordon_app")
    op.execute("GRANT SELECT, INSERT, UPDATE ON hitl_approvals TO cordon_app")


def downgrade() -> None:
    op.execute("DROP TABLE hitl_approvals")
