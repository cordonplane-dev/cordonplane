"""Split wrapped DEKs from encrypted payloads. Existing v1 rows keep NULL metadata."""

from alembic import op

revision = "0008_vault_keys"
down_revision = "0007_oidc"
TABLES = ("tenant_provider_credentials", "tenant_siem_sinks")


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"""ALTER TABLE {table}
          ADD COLUMN wrapped_dek BYTEA, ADD COLUMN kek_id TEXT, ADD COLUMN kek_version TEXT,
          ADD CONSTRAINT complete_envelope CHECK (num_nonnulls(wrapped_dek,kek_id,kek_version) IN (0,3))""")
        op.execute(
            f"GRANT UPDATE(wrapped_dek,kek_id,kek_version) ON {table} TO cordon_app"
        )
    op.execute("""ALTER TABLE tenant_provider_credentials
        DROP CONSTRAINT tenant_provider_credentials_key_nonce_or_version_check,
        ADD CONSTRAINT provider_format CHECK (
            (key_nonce_or_version=1 AND wrapped_dek IS NULL) OR
            (key_nonce_or_version=2 AND wrapped_dek IS NOT NULL))""")


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE")
        op.execute(f"""DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {table} WHERE wrapped_dek IS NOT NULL) THEN
                RAISE EXCEPTION 'Restore v1 envelopes before downgrade';
            END IF;
        END $$""")
    op.execute("""ALTER TABLE tenant_provider_credentials DROP CONSTRAINT provider_format,
        ADD CONSTRAINT tenant_provider_credentials_key_nonce_or_version_check CHECK(key_nonce_or_version=1)""")
    for table in TABLES:
        op.execute(
            f"ALTER TABLE {table} DROP CONSTRAINT complete_envelope, DROP COLUMN wrapped_dek, DROP COLUMN kek_id, DROP COLUMN kek_version"
        )
