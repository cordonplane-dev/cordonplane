from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.audit.hash_chain import GENESIS_HASH, event_hash, payload_sha256, verify_chain

SECRET = b"offline-test"


@pytest.fixture
def chain():
    events = []
    previous = GENESIS_HASH
    tenant = uuid4()
    for seq in range(1, 4):
        row = {
            "id": uuid4(),
            "tenant_id": tenant,
            "seq": seq,
            "actor_id": "tester",
            "tool_name": "lookup",
            "decision": "allow",
            "payload_sha256": payload_sha256({"value": seq}),
            "prev_hash": previous,
            "created_at": datetime.now(UTC),
        }
        previous = row["event_hash"] = event_hash(row, SECRET)
        events.append(row)
    return events


def test_deterministic(chain):
    assert payload_sha256({"a": 1, "b": 2}) == payload_sha256({"b": 2, "a": 1})
    assert (
        event_hash(dict(reversed(chain[0].items())), SECRET) == chain[0]["event_hash"]
    )
    assert verify_chain(chain, SECRET)
    assert not verify_chain(chain, b"incorrect")


def test_deletion_and_reordering(chain):
    assert not verify_chain(chain[1:], SECRET)
    assert not verify_chain(chain[::2], SECRET)
    assert not verify_chain(reversed(chain), SECRET)
    head = chain[-1]["event_hash"]
    assert verify_chain(chain, SECRET, expected_head=head)
    assert not verify_chain(chain[:-1], SECRET, expected_head=head)


@pytest.mark.parametrize(
    "field",
    [
        "id",
        "tenant_id",
        "actor_id",
        "tool_name",
        "decision",
        "payload_sha256",
        "prev_hash",
        "created_at",
        "event_hash",
        "seq",
    ],
)
def test_tampering(chain, field):
    chain[1][field] = 99 if field == "seq" else "changed"
    assert not verify_chain(chain, SECRET)
