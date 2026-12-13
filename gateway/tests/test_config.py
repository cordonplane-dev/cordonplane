import pytest
from pydantic import SecretStr

from app.core import redis
from app.core.config import Settings


@pytest.mark.parametrize("prefix", ["deva:", "devb:"])
def test_offline_settings(tmp_path, monkeypatch, prefix):
    values = {
        "APP_ENV": "test",
        "DATABASE_URL": "postgresql+asyncpg://app:private-app@example.invalid/db",
        "DATABASE_ADMIN_URL": "postgresql+asyncpg://admin:private-admin@example.invalid/db",
        "REDIS_URL": "redis-cli --tls -u redis://default:private-cache@example.invalid:6379",
        "REDIS_KEY_PREFIX": prefix,
        "MASTER_ENCRYPTION_KEY": "private-encryption",
        "HMAC_SIGNING_SECRET": "private-signing",
        "PII_SPACY_MODEL": "en_core_web_sm",
    }
    for key in values:
        monkeypatch.delenv(key, raising=False)
    env = tmp_path / "offline.env"
    env.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
    settings = Settings(_env_file=env)
    monkeypatch.setattr(redis, "get_settings", lambda: settings)
    assert settings.app_env == "test"
    assert settings.pii_spacy_model == "en_core_web_sm"
    assert settings.redis_url.get_secret_value().startswith("rediss://")
    assert redis.redis_key("counter") == prefix + "counter"
    for field in (
        "database_url",
        "database_admin_url",
        "redis_url",
        "master_encryption_key",
        "hmac_signing_secret",
    ):
        assert isinstance(getattr(settings, field), SecretStr)
    assert "private-" not in str(settings) + repr(settings)
