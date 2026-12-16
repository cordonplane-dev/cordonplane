import asyncio
from dataclasses import dataclass
from decimal import ROUND_CEILING, Decimal
from uuid import UUID

from redis.exceptions import RedisError

from app.core.config import get_settings
from app.core.redis import redis_client, redis_key

# One hash per tenant. Server time keeps UTC windows consistent across workers.
RESERVE = """
local now = tonumber(redis.call('TIME')[1])
local minute = math.floor(now / 60)
local day = math.floor(now / 86400)
local state = redis.call('HMGET', KEYS[1], 'minute', 'requests', 'day', 'spent')
local requests = tonumber(state[1]) == minute and tonumber(state[2]) or 0
local spent = tonumber(state[3]) == day and tonumber(state[4]) or 0
local cost = tonumber(ARGV[1])
if requests >= tonumber(ARGV[2]) then return {-1, day} end
if spent + cost > tonumber(ARGV[3]) then return {-2, day} end
redis.call('HSET', KEYS[1], 'minute', minute, 'requests', requests + 1,
           'day', day, 'spent', spent + cost)
redis.call('EXPIRE', KEYS[1], 86400)
return {1, day}
"""

REFUND = """
if tonumber(redis.call('HGET', KEYS[1], 'day')) == tonumber(ARGV[1]) then
    local spent = tonumber(redis.call('HGET', KEYS[1], 'spent'))
    redis.call('HSET', KEYS[1], 'spent', math.max(0, spent - tonumber(ARGV[2])))
end
return 1
"""


def budget_key(tenant_id: UUID) -> str:
    return redis_key(f"budget:{tenant_id}")


@dataclass(frozen=True)
class Reservation:
    key: str
    day: int
    cost: int

    async def refund(self) -> None:
        async with asyncio.timeout(5), redis_client() as client:
            await client.eval(REFUND, 1, self.key, self.day, self.cost)


async def reserve(tenant_id: UUID, cost_usd: float) -> Reservation | str:
    settings = get_settings()
    key = budget_key(tenant_id)
    # Integer microdollars, rounding a fractional charge up and the limit down.
    limit = int(Decimal(str(settings.daily_budget_usd)) * 1_000_000)
    cost = int(
        (Decimal(str(cost_usd)) * 1_000_000).to_integral_value(rounding=ROUND_CEILING)
    )
    if cost > limit:
        return "budget_exceeded"
    try:
        async with asyncio.timeout(5), redis_client() as client:
            result, day = await client.eval(
                RESERVE, 1, key, cost, settings.requests_per_minute, limit
            )
    except (RedisError, OSError, ValueError, TypeError):
        return "budget_unavailable"
    if result == 1:
        return Reservation(key, day, cost)
    return {-1: "rate_limit_exceeded", -2: "budget_exceeded"}.get(
        result, "budget_unavailable"
    )
