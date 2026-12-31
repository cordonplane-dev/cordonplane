import asyncio
from ipaddress import IPv6Address, ip_address

from redis.exceptions import RedisError
from starlette.requests import Request

from app.core.config import get_settings
from app.core.redis import redis_client, redis_key
from app.middleware.auth import key_digest

CHECK_WINDOW = """
local now = tonumber(redis.call('TIME')[1])
local window = tonumber(ARGV[1])
local retry = window - now % window
local count = redis.call('INCR', KEYS[1])
redis.call('EXPIREAT', KEYS[1], now + retry)
if count > tonumber(ARGV[2]) then return retry end
return 0
"""


class PreauthLimited(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after


class PreauthUnavailable(Exception):
    pass


def client_address(request: Request, trust_proxy: bool) -> str:
    peer = request.client.host if request.client else ""
    forwarded = request.headers.getlist("x-forwarded-for") if trust_proxy else []
    candidates = [forwarded[0].strip(), peer] if len(forwarded) == 1 else [peer]
    for host in candidates:
        if "%" in host:
            continue
        try:
            address = ip_address(host)
        except ValueError:
            continue
        if isinstance(address, IPv6Address) and address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(address)
    return "unknown"


async def check_preauth(request: Request) -> None:
    settings = get_settings()
    if not settings.oidc_preauth_enabled:
        return
    address = client_address(request, settings.trust_proxy_headers)
    digest = key_digest(f"oidc-preauth:{address}")
    key = redis_key(f"oidc-preauth:{digest}")
    window = settings.oidc_preauth_window_seconds
    try:
        async with asyncio.timeout(5), redis_client() as client:
            retry = await client.eval(
                CHECK_WINDOW, 1, key, window, settings.oidc_preauth_max_requests
            )
    except (RedisError, OSError, ValueError, TypeError):
        raise PreauthUnavailable from None
    if type(retry) is not int or not 0 <= retry <= window:
        raise PreauthUnavailable
    if retry:
        raise PreauthLimited(retry)
