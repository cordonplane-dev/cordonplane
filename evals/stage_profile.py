"""Time the gateway's existing spans locally, with no tracer or exporter."""

from collections import Counter
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from time import perf_counter
from unittest.mock import patch

from app.core import logging as access
from app.core import metrics, telemetry
from app.middleware import context
from app.proxy import router

STAGES = (
    "auth",
    "pii_redact",
    "policy_eval",
    "hitl_gate",
    "budget_reserve",
    "upstream_forward",
    "audit_append",
)
_sample = ContextVar("load_sample", default=None)


@contextmanager
def profile(samples):
    observe = metrics.observe

    @contextmanager
    def timed(name):
        if name == "gateway.request":
            token = _sample.set(Counter())
            try:
                yield
            finally:
                _sample.reset(token)
            return
        sample = _sample.get()
        start = perf_counter()
        if sample is not None and name == "pii_redact" and "pii_redact" not in sample:
            sample["pre_redaction"] = (start - sample["auth_end"]) * 1000
        try:
            yield
        finally:
            if sample is not None:
                end = perf_counter()
                sample[name] += (end - start) * 1000
                if name in {"auth", "audit_append"}:
                    sample[name + "_end"] = end

    def collect(obs, elapsed):
        observe(obs, elapsed)
        if obs.route == "/v1/mcp/invoke":
            row = dict(_sample.get())
            row["post_audit"] = (perf_counter() - row["audit_append_end"]) * 1000
            row["full"] = (elapsed - obs.upstream) * 1000
            row["deterministic"] = row["full"] - row["pii_redact"]
            row["residual"] = row["deterministic"] - sum(
                row.get(stage, 0)
                for stage in STAGES
                if stage not in {"pii_redact", "upstream_forward"}
            )
            samples.append(row)

    with ExitStack() as stack:
        for module in (access, context, router, telemetry):
            stack.enter_context(patch.object(module, "span", timed))
        stack.enter_context(patch.object(metrics, "observe", collect))
        yield
