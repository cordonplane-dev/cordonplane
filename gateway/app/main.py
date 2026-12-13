import asyncio
from collections.abc import Awaitable, Callable

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.core.db import session_factory
from app.core.redis import redis_client

app = FastAPI()


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


async def check_database() -> bool:
    async with session_factory()() as session:
        return bool(await session.scalar(text("SELECT 1")) == 1)


async def check_redis() -> bool:
    async with redis_client() as client:
        return bool(await client.ping())


async def probe(check: Callable[[], Awaitable[bool]]) -> str:
    try:
        async with asyncio.timeout(5):
            if await check():
                return "ok"
    except Exception:  # noqa: BLE001 - Never expose dependency failures to callers.
        return "unavailable"
    return "unavailable"


@app.get("/readyz")
async def readyz() -> JSONResponse:
    database, redis = await asyncio.gather(probe(check_database), probe(check_redis))
    return JSONResponse(
        {"database": database, "redis": redis},
        status_code=200 if database == redis == "ok" else 503,
    )
