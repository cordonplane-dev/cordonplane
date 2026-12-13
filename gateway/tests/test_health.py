from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app import main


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
