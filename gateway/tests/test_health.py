import asyncio
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from app import main
from app.core import metrics


def test_healthz_offline(monkeypatch):
    def unexpected():
        pytest.fail("Liveness accessed a dependency")

    monkeypatch.setattr(main, "session_factory", unexpected)
    monkeypatch.setattr(main, "redis_client", unexpected)
    assert TestClient(main.app).get("/healthz").status_code == 200


@pytest.mark.parametrize("failed", ["database", "redis", None])
def test_readiness(monkeypatch, failed):
    for component in ("database", "redis"):
        error = ConnectionError("private-connection") if component == failed else None
        monkeypatch.setattr(
            main, f"check_{component}", AsyncMock(return_value=True, side_effect=error)
        )
    response = TestClient(main.app).get("/readyz")
    assert response.status_code == (503 if failed else 200)
    assert response.json() == {
        component: "unavailable" if component == failed else "ok"
        for component in ("database", "redis")
    }


def sample(name):
    return int(
        next(
            line.split()[-1]
            for line in metrics.render().splitlines()
            if line.startswith(name + " ")
        )
    )


@pytest.mark.parametrize(
    "error,reason",
    [
        (TimeoutError, "timeout"),
        (PoolTimeoutError, "timeout"),
        (RedisTimeoutError, "timeout"),
        (ConnectionError, "connection"),
        (ValueError, "error"),
        (None, "negative"),
    ],
)
def test_probe_diagnostics(monkeypatch, caplog, error, reason):
    secret = "private-connection-detail"
    monkeypatch.setattr(
        main,
        "check_redis",
        AsyncMock(return_value=False, side_effect=error(secret) if error else None),
    )
    monkeypatch.setattr(main, "check_database", AsyncMock(return_value=True))
    failures = (
        f'cordonplane_readiness_failures_total{{dependency="redis",reason="{reason}"}}'
    )
    count = 'cordonplane_readiness_duration_seconds_count{dependency="redis"}'
    success = 'cordonplane_readiness_duration_seconds_count{dependency="database"}'
    before = [sample(k) for k in (failures, count, success)]
    response = TestClient(main.app).get("/readyz")
    assert response.status_code == 503
    assert response.json() == {"database": "ok", "redis": "unavailable"}
    assert [sample(k) for k in (failures, count, success)] == [n + 1 for n in before]
    assert f"dependency=redis reason={reason} duration_ms=" in caplog.text
    assert secret not in caplog.text + metrics.render() + response.text
    assert all(
        r.exc_info is None for r in caplog.records if r.name == "cordonplane.readiness"
    )


@pytest.mark.asyncio
async def test_deadline_and_recovery(monkeypatch, caplog):
    monkeypatch.setattr(main, "_PROBE_SECONDS", 0.02)
    monkeypatch.setattr(main, "check_database", asyncio.Event().wait)
    monkeypatch.setattr(main, "check_redis", AsyncMock(return_value=True))
    assert (await main.readyz()).status_code == 503
    assert "dependency=database reason=deadline" in caplog.text
    monkeypatch.setattr(main, "check_database", AsyncMock(return_value=True))
    assert (await main.readyz()).status_code == 200


@pytest.mark.asyncio
async def test_cancel_is_not_a_dependency_failure(caplog):
    with pytest.raises(asyncio.CancelledError):
        await main.probe("database", AsyncMock(side_effect=asyncio.CancelledError))
    assert not caplog.records


def test_readiness_histogram_labels():
    name = "cordonplane_readiness_duration_seconds"
    data = metrics.render()
    assert data.count(f"# TYPE {name} histogram") == 1
    for dependency in ("database", "redis"):
        label = f'dependency="{dependency}"'
        assert sample(f'{name}_bucket{{{label},le="+Inf"}}') == sample(
            f"{name}_count{{{label}}}"
        )
        assert f"{name}_sum{{{label}}} " in data
