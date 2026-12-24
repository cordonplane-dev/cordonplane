import asyncio
import hmac
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from time import perf_counter
from typing import Any, Literal

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy import text
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.admin.oidc import router as oidc_router
from app.admin.providers import router as providers_router
from app.admin.router import router as admin_router
from app.admin.siem import router as siem_router
from app.audit.siem import dispatching
from app.core.config import CorsSettings, get_settings
from app.core.db import session_factory
from app.core.logging import RequestLogging, configure
from app.core.metrics import observe_readiness, render
from app.core.redis import redis_client
from app.core.telemetry import tracing
from app.llm.router import router as llm_router
from app.middleware.context import RequestContext
from app.pii.redactor import PresidioPIIRedactor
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
        await PresidioPIIRedactor(runtime.pii_spacy_model).redact("warmup@example.org")
        async with dispatching():
            yield


app = FastAPI(title="CordonPlane Gateway", version="1.1.0", lifespan=lifespan)
app.add_middleware(RequestContext)
# RequestContext can reject a request before its endpoint runs.
gateway_errors: dict[int | str, dict[str, Any]] = {
    401: {"description": "Missing or invalid gateway credentials"},
    503: {"description": "Gateway dependency unavailable"},
}
admin_errors = {
    **gateway_errors,
    403: {"description": "Unmapped role or insufficient privileges"},
}
app.include_router(router, responses=gateway_errors)
app.include_router(admin_router, responses=admin_errors)
app.include_router(oidc_router, responses=admin_errors)
app.include_router(providers_router, responses=admin_errors)
app.include_router(siem_router, responses=admin_errors)
app.include_router(llm_router, responses=gateway_errors)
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


class SecurityHeaders:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def respond(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                if scope["path"].startswith("/v1/"):
                    headers["Cache-Control"] = "no-store"
                if runtime.production:
                    headers["Strict-Transport-Security"] = "max-age=31536000"
            await send(message)

        await self.app(scope, receive, respond)


app.add_middleware(SecurityHeaders)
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


_readiness_log = logging.getLogger("cordonplane.readiness")
_PROBE_SECONDS = 5


async def probe(
    dependency: Literal["database", "redis"], check: Callable[[], Awaitable[bool]]
) -> str:
    start = perf_counter()
    deadline = asyncio.timeout(_PROBE_SECONDS)
    try:
        async with deadline:
            reason = "ok" if await check() else "negative"
    except TimeoutError:
        reason = "deadline" if deadline.expired() else "timeout"
    except (PoolTimeoutError, RedisTimeoutError):
        reason = "timeout"
    except (ConnectionError, RedisConnectionError):
        reason = "connection"
    except Exception:  # noqa: BLE001 - Keep dependency details private and return 503.
        reason = "error"

    elapsed = perf_counter() - start
    observe_readiness(dependency, reason, elapsed)
    if reason == "ok":
        return "ok"
    _readiness_log.warning(
        "Readiness failed dependency=%s reason=%s duration_ms=%.1f",
        dependency,
        reason,
        elapsed * 1000,
    )
    return "unavailable"


@app.get("/readyz", responses={503: {"description": "Database or Redis unavailable"}})
async def readyz() -> JSONResponse:
    database, redis = await asyncio.gather(
        probe("database", check_database), probe("redis", check_redis)
    )
    return JSONResponse(
        {"database": database, "redis": redis},
        status_code=200 if database == redis == "ok" else 503,
    )
