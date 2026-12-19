"""Publish all active tenant heads. Nonzero exit if any tenant fails."""

import asyncio
import sys
from pathlib import Path

from sqlalchemy import text

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))

from app.audit.anchors import DisabledSink, anchor_sink
from app.audit.checkpoints import NoEvents, publish_head
from app.core.config import get_settings
from app.core.db import session_factory


async def run() -> int:
    sink = anchor_sink(get_settings())
    if isinstance(sink, DisabledSink):
        print("Anchoring disabled")
        return 0
    async with session_factory().begin() as session:
        tenants = (
            await session.scalars(
                text("SELECT id FROM tenants WHERE status='active' ORDER BY id")
            )
        ).all()
    failed = skipped = 0
    for tenant in tenants:
        try:
            await publish_head(tenant, sink)
        except NoEvents:
            skipped += 1
        except Exception as exc:  # noqa: BLE001 - continue other tenants without logging credentials
            failed += 1
            print(f"Tenant {tenant} failed ({type(exc).__name__})", file=sys.stderr)
    print(
        f"Published or current {len(tenants) - failed - skipped}, empty {skipped}, failed {failed}"
    )
    return int(bool(failed))


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(run()))
    except Exception as exc:  # noqa: BLE001 - keep connection errors and credentials private
        raise SystemExit(f"Anchor job failed ({type(exc).__name__})") from None
