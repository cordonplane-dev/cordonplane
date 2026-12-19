"""Private provider: no SDK imports, worker threads or exporter until configured."""

from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from time import perf_counter
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from opentelemetry.trace import Tracer

_tracer: "Tracer | None" = None


@contextmanager
def tracing(endpoint: str, service: str) -> Iterator[None]:
    global _tracer
    if not endpoint.strip():
        yield
        return
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(
        resource=Resource({"service.name": service}), shutdown_on_exit=False
    )
    try:
        exporter = OTLPSpanExporter(endpoint=endpoint.rstrip("/") + "/v1/traces")
        provider.add_span_processor(BatchSpanProcessor(exporter))
        _tracer = provider.get_tracer("cordonplane")
        yield
    finally:
        _tracer = None
        provider.shutdown()


def span(name: str) -> Any:
    if _tracer is None:
        return nullcontext()
    # Exceptions may contain provider responses, SQL parameters or prompts.
    return _tracer.start_as_current_span(
        name, record_exception=False, set_status_on_exception=False
    )


def trace_ids() -> dict[str, str]:
    if _tracer is None:
        return {}
    from opentelemetry.trace import get_current_span

    ctx = get_current_span().get_span_context()
    if not ctx.is_valid:
        return {}
    return {"trace_id": f"{ctx.trace_id:032x}", "span_id": f"{ctx.span_id:016x}"}


@dataclass
class Observation:
    request_id: str
    method: str
    route: str
    tenant_id: str | None = None
    decision: str = "none"
    status_code: int = 500
    latency_ms: float = 0
    upstream: float = 0


current: ContextVar[Observation | None] = ContextVar("gateway_request", default=None)


@contextmanager
def upstream_wait() -> Iterator[None]:
    with span("upstream_forward"):
        start = perf_counter()
        try:
            yield
        finally:
            obs = current.get()
            if obs:
                obs.upstream += perf_counter() - start
