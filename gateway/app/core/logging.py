"""Correlated access logging without request bodies, query strings or headers."""

import json
import logging
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from time import perf_counter
from uuid import uuid4

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core import metrics
from app.core.telemetry import Observation, current, span, trace_ids

_sensitive = re.compile(
    r"authorization|api[-_ ]?key|password|secret|token|bearer|(?:sk-|cp_|ghp_)\S+|://[^/\s]+@",
    re.IGNORECASE,
)
_id = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_access = logging.getLogger("cordonplane.request")


def scrub(value: str) -> str:
    # Reject the whole message, including nested reprs and multi-word credentials.
    return "[REDACTED]" if _sensitive.search(value) else value


class SecretFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = scrub(record.getMessage())
        record.name = scrub(record.name or "root")
        record.args = ()
        record.exc_info = record.exc_text = record.stack_info = None
        for key in vars(record):
            if _sensitive.search(key):
                setattr(record, key, "[REDACTED]")
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        obs = current.get()
        return json.dumps(
            {
                "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
                "level": record.levelname,
                "logger": scrub(record.name or "root"),
                "message": scrub(record.getMessage()),
                "request_id": obs.request_id if obs else None,
                "tenant_id": obs.tenant_id if obs else None,
                "route": obs.route if obs else None,
                "method": obs.method if obs else None,
                "status_code": obs.status_code if obs else None,
                "decision": obs.decision if obs else None,
                "latency_ms": round(obs.latency_ms, 3) if obs else None,
                **trace_ids(),
            }
        )


@contextmanager
def configure(level: str, fmt: str) -> Iterator[None]:
    handler = logging.StreamHandler()
    handler.addFilter(SecretFilter())
    handler.setFormatter(
        JsonFormatter()
        if fmt == "json"
        else logging.Formatter("%(levelname)s %(name)s %(message)s")
    )
    root = logging.getLogger()
    old = root.handlers, root.level
    root.handlers = [handler]
    root.setLevel(level)
    names = ["uvicorn", "uvicorn.error", "uvicorn.access"]
    previous = [
        (l, l.handlers, l.propagate, l.disabled) for l in map(logging.getLogger, names)
    ]
    # Uvicorn's default access log includes the untrusted query string.
    logging.getLogger("uvicorn.access").disabled = True
    for name in ("uvicorn", "uvicorn.error"):
        logger = logging.getLogger(name)
        logger.handlers = []
        logger.propagate = True
    try:
        yield
    finally:
        root.handlers, level_before = old
        root.setLevel(level_before)
        for logger, handlers, propagate, disabled in previous:
            logger.handlers, logger.propagate, logger.disabled = (
                handlers,
                propagate,
                disabled,
            )
        handler.close()


class RequestLogging:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = perf_counter()
        headers = Headers(scope=scope)
        ids = headers.getlist("x-request-id")
        rid = ids[0] if len(ids) == 1 else ""
        if (
            not _id.fullmatch(rid)
            or scrub(rid) != rid
            or any(
                rid in value for key, value in headers.items() if _sensitive.search(key)
            )
        ):
            rid = str(uuid4())
        scope.setdefault("state", {})["request_id"] = rid
        path = scope["path"]
        # Auth may short-circuit before routing. Never fall back to an arbitrary URL.
        route = (
            path
            if path in {"/v1/chat/completions", "/v1/messages", "/v1/mcp/invoke"}
            else "unmatched"
        )
        obs = Observation(rid, scope["method"], route)
        token = current.set(obs)

        async def respond(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["X-Request-ID"] = rid
                obs.status_code = message["status"]
            await send(message)

        try:
            with span("gateway.request"):
                try:
                    await self.app(scope, receive, respond)
                finally:
                    elapsed = perf_counter() - start
                    obs.latency_ms = elapsed * 1000
                    obs.route = getattr(scope.get("route"), "path", None) or route
                    if obs.decision == "none" and obs.status_code in {401, 403}:
                        obs.decision = "deny"
                    metrics.observe(obs, elapsed)
                    _access.info("Request completed")
        finally:
            current.reset(token)
