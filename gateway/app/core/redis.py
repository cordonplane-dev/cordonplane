from redis.asyncio import Redis

from app.core.config import get_settings


def redis_client() -> Redis:
    return Redis.from_url(get_settings().redis_url.get_secret_value())


def redis_key(key: str) -> str:
    return get_settings().redis_key_prefix + key
