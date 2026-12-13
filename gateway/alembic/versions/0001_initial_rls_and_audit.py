"""Initial tenant policies and append-only audit events."""

from alembic import op

revision = "0001_initial_rls_and_audit"
down_revision = None


def upgrade() -> None:
    # Owner default grants also apply to Alembic's bookkeeping table.
    op.execute("REVOKE ALL ON alembic_version FROM cordon_app")
    op.execute("""
        CREATE TABLE tenants (
            id UUID PRIMARY KEY,
            name TEXT NOT NULL,
            slug TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute("""
        CREATE TABLE policies (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            cel_expression TEXT NOT NULL,
            effect TEXT NOT NULL,
            priority INT NOT NULL DEFAULT 100,
            enabled BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute("""
        CREATE TABLE audit_events (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            seq BIGINT NOT NULL,
            actor_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            decision TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, seq)
        )
    """)
    tenant_filter = (
        "tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid"
    )
    for table in ("policies", "audit_events"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"""
            CREATE POLICY tenant_isolation ON {table}
            USING ({tenant_filter}) WITH CHECK ({tenant_filter})
        """)
    op.execute("""
        CREATE FUNCTION reject_audit_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_events is append-only';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation()
    """)
    op.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, policies TO cordon_app"
    )
    op.execute("REVOKE ALL ON audit_events FROM cordon_app")
    op.execute("GRANT SELECT, INSERT ON audit_events TO cordon_app")


def downgrade() -> None:
    op.execute("DROP TABLE audit_events")
    op.execute("DROP FUNCTION reject_audit_mutation()")
    op.execute("DROP TABLE policies")
    op.execute("DROP TABLE tenants")
