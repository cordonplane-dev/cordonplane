import asyncio
from types import SimpleNamespace

import pytest
from evals.offline_gateway import TENANT, LocalBudget

from app.budget import enforcer
from app.core import redis


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rpm, daily, denial",
    [(60, 1.0, "budget_exceeded"), (2, 10.0, "rate_limit_exceeded")],
)
async def test_concurrent_reservations_near_limit(monkeypatch, rpm, daily, denial):
    settings = SimpleNamespace(
        redis_key_prefix="offline:", daily_budget_usd=daily, requests_per_minute=rpm
    )
    budget = LocalBudget()
    monkeypatch.setattr(enforcer, "get_settings", lambda: settings)
    monkeypatch.setattr(redis, "get_settings", lambda: settings)
    monkeypatch.setattr(enforcer, "redis_client", lambda: budget)
    assert isinstance(await enforcer.reserve(TENANT, 0.75), enforcer.Reservation)

    ready = asyncio.Barrier(8)
    evaluate = budget.eval

    async def contended(*args):
        await ready.wait()
        return await evaluate(*args)

    monkeypatch.setattr(budget, "eval", contended)
    async with asyncio.timeout(5):
        outcomes = await asyncio.gather(
            *(enforcer.reserve(TENANT, 0.25) for _ in range(8))
        )
    assert outcomes.count(denial) == 7
    assert sum(isinstance(result, enforcer.Reservation) for result in outcomes) == 1
    assert budget.buckets == {enforcer.budget_key(TENANT): [2, 1_000_000]}
