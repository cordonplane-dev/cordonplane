"""Per-tenant audit chains. Store the trusted head separately to detect truncation."""

import hashlib
import hmac
import json
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from uuid import UUID

GENESIS_HASH = "0" * 64


def _encode(value: object) -> str:
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime) and value.utcoffset() is not None:
        return value.astimezone(UTC).isoformat()
    raise TypeError("Expected JSON, UUID or timezone-aware datetime")


def canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=_encode,
    ).encode("utf-8")


def payload_sha256(payload: object) -> str:
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def event_hash(event: Mapping[str, object], secret: bytes) -> str:
    data = {key: value for key, value in event.items() if key != "event_hash"}
    for field in ("actor_sub","actor_type","actor_role"):
        if data.get(field) is None:
            data.pop(field,None)
    # Pre-vault rows have no usage field in their signed representation.
    if data.get("llm_usage") is None:
        data.pop("llm_usage", None)
    return hmac.new(secret, canonical_json(data), hashlib.sha256).hexdigest()


def verify_chain(
    events: Iterable[Mapping[str, object]],
    secret: bytes,
    *,
    expected_head: str | None = None,
) -> bool:
    previous = GENESIS_HASH
    tenant = None
    for seq, event in enumerate(events, start=1):
        if seq == 1:
            tenant = event.get("tenant_id")
        if tenant is None or event.get("tenant_id") != tenant:
            return False
        if event.get("seq") != seq or event.get("prev_hash") != previous:
            return False
        digest = event.get("event_hash")
        try:
            if not isinstance(digest, str) or not hmac.compare_digest(
                digest, event_hash(event, secret)
            ):
                return False
        except (TypeError, ValueError):
            return False
        previous = digest
    return tenant is not None and (expected_head is None or previous == expected_head)
