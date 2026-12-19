import asyncio
import hmac
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import text
from starlette.middleware.base import RequestResponseEndpoint

from app.admin.providers import router as providers_router
from app.admin.router import router as admin_router
from app.core.config import CorsSettings, get_settings
from app.core.db import session_factory
from app.core.logging import RequestLogging, configure
from app.core.metrics import render
from app.core.redis import redis_client
from app.core.telemetry import tracing
from app.llm.router import router as llm_router
from app.middleware.context import request_context
from app.proxy.router import router

# Development liveness works without a database configuration. Production must
# validate the entire settings object before the ASGI app can accept traffic.
runtime = CorsSettings()
if runtime.production:
    runtime = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    with (
        configure(runtime.log_level, runtime.log_format),
        tracing(runtime.otel_exporter_otlp_endpoint, runtime.otel_service_name),
    ):
        yield


app = FastAPI(lifespan=lifespan)
app.middleware("http")(request_context)
app.include_router(router)
app.include_router(admin_router)
app.include_router(providers_router)
app.include_router(llm_router)
app.add_middleware(
    CORSMiddleware,
    allow_origins=runtime.cors_allowed_origins,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=[
        "Authorization",
        "X-API-Key",
        "X-Approval-ID",
        "X-Request-ID",
        "Content-Type",
    ],
    expose_headers=["X-Request-ID"],
)


@app.middleware("http")
async def security_headers(
    request: Request, call_next: RequestResponseEndpoint
) -> Response:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/v1/"):
        response.headers["Cache-Control"] = "no-store"
    if runtime.production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


app.add_middleware(RequestLogging)


@app.get(
    "/metrics",
    response_class=PlainTextResponse,
    responses={
        401: {"description": "Invalid metrics token"},
        404: {"description": "Metrics disabled"},
    },
)
async def metrics(request: Request) -> Response:
    token = runtime.metrics_auth_token.get_secret_value().strip()
    if not token and runtime.production:
        return Response(status_code=404)
    if token:
        values = request.headers.getlist("authorization")
        scheme, _, value = (
            values[0].partition(" ") if len(values) == 1 else ("", "", "")
        )
        if scheme.lower() != "bearer" or not hmac.compare_digest(
            value.encode(), token.encode()
        ):
            return Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    return Response(
        render(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@app.exception_handler(RequestValidationError)
async def invalid_request(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    return JSONResponse({"detail": "Invalid request"}, status_code=422)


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
