import asyncio
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.core.db import session_factory
from app.core.redis import redis_client
from app.middleware.context import request_context
from app.proxy.router import router

app = FastAPI()
app.middleware("http")(request_context)
app.include_router(router)


@app.exception_handler(RequestValidationError)
async def invalid_request(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    return JSONResponse({"detail": "Invalid invocation request"}, status_code=422)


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
