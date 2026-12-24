import json
import logging
import re
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
from evals.offline_gateway import (
    INVOKE,
    USER,
    invocation,
    offline_gateway,
    seed_policies,
)
from fastapi.testclient import TestClient
from opentelemetry.exporter.otlp.proto.http import trace_exporter
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import SecretStr

from app import main
from app.core import telemetry
from app.core.logging import JsonFormatter, SecretFilter


def test_correlation(monkeypatch, capsys):
    monkeypatch.setattr(main.runtime, "log_format", "json")
    monkeypatch.setattr(main.runtime, "log_level", "INFO")
    with TestClient(main.app) as client:
        response = client.get("/healthz", headers={"X-Request-ID": "job-17"})
        assert response.headers["X-Request-ID"] == "job-17"
        assert UUID(
            client.get("/healthz", headers={"X-Request-ID": "bad id"}).headers[
                "X-Request-ID"
            ]
        )
        denied = client.post("/v1/mcp/invoke", headers={"X-Request-ID": "job-18"})
        assert denied.status_code == 401 and denied.headers["X-Request-ID"] == "job-18"
    logs = [
        json.loads(line)
        for line in capsys.readouterr().err.splitlines()
        if line.startswith("{")
    ]
    entries = [r for r in logs if r["logger"] == "cordonplane.request"]
    assert entries[0]["request_id"] == "job-17"
    assert entries[0]["route"] == "/healthz"
    assert entries[-1]["decision"] == "deny"
    assert entries[-1]["status_code"] == 401
    assert entries[-1]["latency_ms"] > 0
    assert telemetry.current.get() is None


@pytest.mark.parametrize(
    "field",
    [
        "Authorization",
        "X-Api-Key",
        "api_key",
        "password",
        "client_secret",
        "access_token",
        "Bearer",
    ],
)
def test_scrub(field):
    marker = str(uuid4())
    record = logging.makeLogRecord(
        {"msg": "headers %s", "args": ({field: marker},), field: marker}
    )
    assert SecretFilter().filter(record)
    assert marker not in JsonFormatter().format(record)
    assert marker not in repr(vars(record))
    assert record.getMessage() == "[REDACTED]"


def test_otel_off(monkeypatch):
    exporter = Mock()
    monkeypatch.setattr(trace_exporter, "OTLPSpanExporter", exporter)
    with telemetry.tracing("", "test"), telemetry.span("auth"):
        assert telemetry.trace_ids() == {}
    exporter.assert_not_called()


def test_otel_local_only(monkeypatch):
    sink = InMemorySpanExporter()
    exporter = Mock(return_value=sink)
    monkeypatch.setattr(trace_exporter, "OTLPSpanExporter", exporter)
    with (
        telemetry.tracing("https://collector.invalid/", "test"),
        pytest.raises(ValueError),
        telemetry.span("auth"),
    ):
        ids = telemetry.trace_ids()
        raise ValueError("private input")
    exporter.assert_called_once_with(endpoint="https://collector.invalid/v1/traces")
    (event,) = sink.get_finished_spans()
    assert event.name == "auth" and not event.events and not event.attributes
    assert ids["trace_id"] == f"{event.context.trace_id:032x}"
    assert ids["span_id"] == f"{event.context.span_id:016x}"


def test_metrics_guard(monkeypatch):
    client = TestClient(main.app)
    monkeypatch.setattr(main.runtime, "app_env", "production")
    monkeypatch.setattr(main.runtime, "metrics_auth_token", SecretStr(""))
    assert client.get("/metrics").status_code == 404
    token = str(uuid4())
    monkeypatch.setattr(main.runtime, "metrics_auth_token", SecretStr(token))
    for headers in (
        {},
        {"X-API-Key": token},
        {"Authorization": "Bearer invalid"},
        {"Authorization": "Basic " + token},
    ):
        assert client.get("/metrics", headers=headers).status_code == 401
    response = client.get("/metrics", headers={"Authorization": "Bearer " + token})
    assert response.status_code == 200 and token not in response.text


def test_metrics_format_and_labels(monkeypatch):
    monkeypatch.setattr(main.runtime, "app_env", "development")
    monkeypatch.setattr(main.runtime, "metrics_auth_token", SecretStr(""))
    client = TestClient(main.app)
    marker = str(uuid4())
    client.get("/healthz", headers={"X-Request-ID": marker})
    client.get("/unknown/" + marker)
    response = client.get("/metrics")
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
    data = response.text
    assert marker not in data and data.endswith("\n")
    assert 'route="/healthz",provider="none",decision="none",status_class="2xx"' in data
    assert set(re.findall(r'(\w+)="', data)) == {
        "route",
        "provider",
        "decision",
        "status_class",
        "dependency",
        "le",
        "entity_type",
        "reason",
        "status",
    }
    assert set(re.findall(r'dependency="([^"]*)"', data)) == {"database", "redis"}
    assert set(
        re.findall(r'cordonplane_readiness_failures_total.*?reason="([^"]*)"', data)
    ) == {"deadline", "timeout", "connection", "negative", "error"}
    for name in ("requests", "pii_redactions", "budget_rejections", "hitl_events"):
        assert f"# TYPE cordonplane_{name}_total counter" in data
    for name in ("request_duration", "pipeline_overhead"):
        metric = "cordonplane_" + name + "_seconds"
        assert f"# TYPE {metric} histogram" in data
        assert f'{metric}_bucket{{le="+Inf"}}' in data
        assert f"{metric}_count " in data and f"{metric}_sum " in data


@pytest.mark.asyncio
async def test_pipeline_spans(monkeypatch):
    sink = InMemorySpanExporter()
    monkeypatch.setattr(trace_exporter, "OTLPSpanExporter", Mock(return_value=sink))
    async with offline_gateway() as (api, _, _):
        await seed_policies(api)
        with telemetry.tracing("https://collector.invalid", "test"):
            response = await api.post(
                INVOKE,
                headers=USER,
                json=invocation("get_customer_profile", {"customer_id": "demo-001"}, 1),
            )
            assert response.status_code == 200
        spans = sink.get_finished_spans()
        assert {s.name for s in spans} == {
            "gateway.request",
            "auth",
            "pii_redact",
            "policy_eval",
            "hitl_gate",
            "budget_reserve",
            "upstream_forward",
            "audit_append",
        }
        assert len({s.context.trace_id for s in spans}) == 1
        assert all(not s.attributes and not s.events for s in spans)
        data = (await api.get("/metrics")).text
        assert re.search(
            r'cordonplane_pii_redactions_total\{entity_type="EMAIL_ADDRESS"\} [1-9]',
            data,
        )
        assert (
            'route="/v1/mcp/invoke",provider="mcp",decision="allow",status_class="2xx"'
            in data
        )
