import asyncio
import base64
import secrets
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import main
from app.core.config import Settings
from app.proxy.client import PublicMCPTransport


@pytest.fixture
def production(monkeypatch):
    for field in Settings.model_fields:
        monkeypatch.delenv(field.upper(), raising=False)
    return {
        "_env_file": None,
        "app_env": "production",
        "database_url": "postgresql+asyncpg://db.example/app?ssl=require",
        "database_admin_url": "postgresql+asyncpg://owner.example/app?ssl=verify-full",
        "redis_url": "rediss://cache.example",
        "redis_key_prefix": "prod:",
        "pii_spacy_model": "en_core_web_sm",
        "master_encryption_key": secrets.token_urlsafe(32),
        "hmac_signing_secret": secrets.token_urlsafe(32),
        "cors_allowed_origins": ("https://console.example",),
        "mcp_upstream": "https://tools.example",
        "mcp_allowlist": ("https://tools.example",),
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("kms_provider","unknown"),
        ("kms_provider","aws_kms"),
        ("cors_allowed_origins", ()),
        ("cors_allowed_origins", ("*",)),
        ("cors_allowed_origins", ("https://*.example",)),
        ("cors_allowed_origins", ("",)),
        ("cors_allowed_origins", ("http://localhost:3000",)),
        ("database_url", "postgresql+asyncpg://db.invalid/db?ssl=disable"),
        ("database_url", "postgresql+asyncpg://db.invalid/db?ssl=require&ssl=disable"),
        ("database_admin_url", "postgresql+asyncpg://db.invalid/db"),
        ("redis_url", "redis://cache.invalid"),
        ("master_encryption_key", "replace_with_32_byte_base64_key"),
        ("master_encryption_key", base64.urlsafe_b64encode(bytes(32)).decode()),
        ("hmac_signing_secret", ""),
        ("hmac_signing_secret", "weak"),
        ("hmac_signing_secret", "a" * 64),
        ("mcp_allowlist", ()),
        ("mcp_allowlist", ("*",)),
        ("mcp_allowlist", ("https://tools.example", "https://127.0.0.1")),
    ],
)
def test_invalid_production(production, field, value):
    production[field] = value
    with pytest.raises(ValidationError):
        Settings(**production)


@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost:8000",
        "https://10.0.0.1",
        "https://[::1]",
        "http://mcp-sandbox:8000",
    ],
)
def test_private_opt_in(production, origin):
    production.update(mcp_upstream=origin, mcp_allowlist=(origin,))
    with pytest.raises(ValidationError):
        Settings(**production)
    assert Settings(**production, allow_private_upstreams=True).production


def test_explicit_settings_required(production):
    assert Settings(**production).production
    with pytest.raises(ValidationError):
        Settings(
            **{**production, "hmac_signing_secret": production["master_encryption_key"]}
        )
    for name in ("mcp_upstream", "mcp_allowlist", "cors_allowed_origins"):
        with pytest.raises(ValidationError):
            Settings(**{k: v for k, v in production.items() if k != name})


@pytest.mark.asyncio
async def test_private_dns_answer_is_blocked(monkeypatch):
    records = [(0, 0, 0, "", ("10.1.2.3", 443))]
    monkeypatch.setattr(
        asyncio.get_running_loop(), "getaddrinfo", AsyncMock(return_value=records)
    )
    async with PublicMCPTransport(trust_env=False) as transport:
        with pytest.raises(ValueError, match="Non-public"):
            await transport.handle_async_request(
                httpx.Request("POST", "https://tools.example")
            )


@pytest.mark.parametrize("env", ["production", "development"])
def test_response_headers(monkeypatch, production, env):
    production["app_env"] = env
    monkeypatch.setattr(main, "runtime", Settings(**production))
    monkeypatch.setattr(main, "check_database", AsyncMock(return_value=True))
    monkeypatch.setattr(main, "check_redis", AsyncMock(side_effect=TimeoutError))
    with TestClient(main.app) as client:
        for path, status in [
            ("/healthz", 200),
            ("/readyz", 503),
            ("/v1/admin/policies", 401),
        ]:
            response = client.get(path)
            assert response.status_code == status
            assert response.headers["X-Content-Type-Options"] == "nosniff"
            assert response.headers["X-Frame-Options"] == "DENY"
            assert response.headers["Referrer-Policy"] == "no-referrer"
            assert ("Strict-Transport-Security" in response.headers) == (
                env == "production"
            )
            if path.startswith("/v1/"):
                assert response.headers["Cache-Control"] == "no-store"
            if path == "/readyz":
                assert response.json() == {"database": "ok", "redis": "unavailable"}
