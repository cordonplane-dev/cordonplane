"""Rotate one vault row per transaction. Only aggregate counts leave this process."""

import argparse
import asyncio
import hmac
import sys
from collections import Counter
from pathlib import Path
from uuid import UUID

from sqlalchemy import text

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))

from app.core import db
from app.core.keys import Context, KeyProvider, active
from app.llm import vault

# Identifiers are fixed here and never supplied by command-line arguments.
TABLES = (
    ("tenant_provider_credentials", "encrypted_api_key", "provider", "provider"),
    ("tenant_siem_sinks", "encrypted_signing_secret", "siem", "id"),
)


async def rotate_row(
    tenant: UUID,
    identity: UUID,
    spec: tuple[str, str, str, str],
    key: KeyProvider,
    dry_run: bool,
) -> str:
    table, column, kind, resource = spec
    params = {"tenant": tenant, "id": identity}
    lock = "" if dry_run else " FOR UPDATE"
    fields = f"{column} AS sealed,wrapped_dek,kek_id,kek_version"
    async with db.tenant_session(tenant) as session:
        row = (
            (
                await session.execute(
                    text(
                        f"SELECT {resource} AS resource,{fields} FROM {table} WHERE tenant_id=:tenant AND id=:id{lock}"
                    ),
                    params,
                )
            )
            .mappings()
            .one_or_none()
        )
        if row is None or (row["kek_id"], row["kek_version"]) == (
            key.kek_id,
            key.kek_version,
        ):
            return "skipped"
        if dry_run:
            return "planned"
        ctx = Context(tenant, kind, str(row["resource"]))
        secret = await vault.unseal_bound(ctx, dict(row))
        envelope = await vault.seal_bound(ctx, secret, key)
        version = "key_nonce_or_version=2," if kind == "provider" else ""
        result = await session.execute(
            text(f"""
            UPDATE {table} SET {column}=:sealed,wrapped_dek=:wrapped_dek,kek_id=:kek_id,
                kek_version=:kek_version,{version}updated_at=CURRENT_TIMESTAMP
            WHERE tenant_id=:tenant AND id=:id RETURNING {fields}
        """),
            {**params, **envelope},
        )
        stored = dict(result.mappings().one())
        check = await vault.unseal_bound(ctx, stored)
        if not hmac.compare_digest(secret.get_secret_value(), check.get_secret_value()):
            raise ValueError("Vault verification failed")
    return "rotated"


async def run(
    *,
    dry_run: bool = False,
    tenant_id: UUID | None = None,
    target_kek_version: str | None = None,
) -> int:
    key = active(vault.get_settings())
    if target_kek_version is not None and target_kek_version != key.kek_version:
        print("Aborted: target does not match active key version.", file=sys.stderr)
        return 2
    if tenant_id is None:
        async with db.session_factory().begin() as session:
            tenants = [
                r[0]
                for r in await session.execute(
                    text("SELECT id FROM tenants ORDER BY id")
                )
            ]
    else:
        tenants = [tenant_id]
    counts: Counter[str] = Counter()
    for tenant in tenants:
        for spec in TABLES:
            async with db.tenant_session(tenant) as session:
                ids = [
                    r[0]
                    for r in await session.execute(
                        text(
                            f"SELECT id FROM {spec[0]} WHERE tenant_id=:tenant ORDER BY id"
                        ),
                        {"tenant": tenant},
                    )
                ]
            for identity in ids:
                counts["scanned"] += 1
                try:
                    outcome = await rotate_row(tenant, identity, spec, key, dry_run)
                except Exception:  # noqa: BLE001 - rollback this row without reporting sensitive errors
                    outcome = "failed"
                counts[outcome] += 1
    labels = ["scanned", "rotated", "skipped", "failed"]
    if dry_run:
        print("Dry run. Active version", key.kek_version)
        labels.append("planned")
    print(" ".join(labels))
    print(" ".join(str(counts[k]).rjust(len(k)) for k in labels))
    return int(bool(counts["failed"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Count candidates without writes or KMS calls",
    )
    parser.add_argument("--tenant-id", type=UUID)
    parser.add_argument(
        "--target-kek-version", help="Require the active version printed by --dry-run"
    )
    try:
        raise SystemExit(asyncio.run(run(**vars(parser.parse_args()))))
    except Exception:  # noqa: BLE001 - suppress connection strings and driver parameters
        raise SystemExit(
            "Rotation aborted. Check configuration and database availability."
        ) from None
