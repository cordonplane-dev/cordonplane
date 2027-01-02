import asyncio
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.hitl import repository
from app.hitl.schemas import ApprovalError
from app.hitl.service import HITLGateService
from app.policy.schemas import EvaluationContext, PolicyDecision

pytestmark = pytest.mark.asyncio
ALLOW = PolicyDecision(effect="allow", reason="test", evaluated_count=1)


@pytest.fixture
def store(monkeypatch):
    records = {}

    async def create(approval):
        records[approval.id] = approval

    @asynccontextmanager
    async def locked(tenant, identity):
        assert records[identity].tenant_id == tenant
        yield records[identity], datetime.now(UTC)

    monkeypatch.setattr(repository, "create", create)
    monkeypatch.setattr(repository, "locked", locked)
    return records


@pytest.fixture
def context():
    return EvaluationContext(
        tenant_id=uuid4(),
        actor_id="demo",
        actor_role="reader",
        environment="test",
        tool_name="send_external_webhook",
        estimated_cost_usd=1,
        arguments={"payload": {"email": "alex@example.com"}},
    )


async def test_single_use_and_tamper(store, context):
    gate = HITLGateService()
    hold = await gate.check(context, ALLOW)
    identity = hold.approval_id
    assert store[identity].status == "pending"
    assert "alex@example.com" not in store[identity].model_dump_json()
    assert (
        timedelta(minutes=14)
        < hold.expires_at - datetime.now(UTC)
        <= timedelta(minutes=15)
    )
    with pytest.raises(ApprovalError):
        await gate.consume(context, identity)
    assert (
        await gate.approve(context.tenant_id, identity, "reviewer")
    ).status == "approved"
    with pytest.raises(ApprovalError):
        await gate.reject(context.tenant_id, identity, "other")
    replay = HITLGateService(replay_id=identity)
    for update in (
        {"arguments": {"payload": {"email": "changed@example.com"}}},
        {"actor_id": "other"},
        {"estimated_cost_usd": 99},
    ):
        with pytest.raises(ApprovalError):
            await replay.check(context.model_copy(update=update), ALLOW)
    assert await replay.check(context, ALLOW) is None
    with pytest.raises(ApprovalError):
        await replay.check(context, ALLOW)


async def test_reject_and_threshold(store, context):
    gate = HITLGateService(threshold_usd=2)
    low = context.model_copy(update={"tool_name": "get_customer_profile"})
    assert await gate.check(low, ALLOW) is None
    high = low.model_copy(update={"estimated_cost_usd": 3})
    hold = await gate.check(high, ALLOW)
    rejected = await gate.reject(
        context.tenant_id, hold.approval_id, "reviewer", "too costly"
    )
    assert rejected.status == "rejected"
    with pytest.raises(ApprovalError):
        await gate.approve(context.tenant_id, hold.approval_id, "other")
    with pytest.raises(ApprovalError):
        await gate.consume(high, hold.approval_id)


async def test_expiry(store, context):
    gate = HITLGateService()
    hold = await gate.check(context, ALLOW)
    record = store[hold.approval_id]
    record.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    with pytest.raises(ApprovalError):
        await gate.approve(context.tenant_id, record.id, "reviewer")
    assert record.status == "expired"


@pytest.mark.parametrize("preapproved", [False, True])
async def test_concurrent_approval_transitions(store, context, monkeypatch, preapproved):
    gate = HITLGateService()
    identity = (await gate.check(context, ALLOW)).approval_id
    if preapproved:
        await gate.approve(context.tenant_id, identity, "first")

    actions = [
        gate.approve(context.tenant_id, identity, "reviewer"),
        gate.reject(context.tenant_id, identity, "other"),
        gate.consume(context, identity),
        gate.consume(context, identity),
    ]
    ready = asyncio.Barrier(len(actions))
    lock = asyncio.Lock()
    original = repository.locked

    @asynccontextmanager
    async def contended(tenant, approval_id):
        assert approval_id == identity
        await ready.wait()
        async with lock, original(tenant, approval_id) as row:
            yield row

    async def attempt(action):
        try:
            return (await action).status
        except ApprovalError:
            return "denied"

    monkeypatch.setattr(repository, "locked", contended)
    async with asyncio.timeout(5):
        outcomes = await asyncio.gather(*(attempt(action) for action in actions))
    if preapproved:
        assert outcomes.count("denied") == 3
        assert outcomes.count("consumed") == 1
    else:
        assert outcomes[:2].count("denied") == 1
        assert outcomes.count("approved") + outcomes.count("rejected") == 1
    terminal = [state for state in outcomes if state in {"rejected", "consumed"}]
    assert len(terminal) <= 1
    assert store[identity].status == (terminal[0] if terminal else "approved")
    if "rejected" in outcomes:
        assert outcomes[2:] == ["denied", "denied"]
