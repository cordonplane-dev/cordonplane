import shlex
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ENV_FILE = Path(__file__).resolve().parents[3] / ".env"


class CorsSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ENV_FILE, extra="ignore", hide_input_in_errors=True
    )
    cors_allowed_origins: tuple[str, ...] = ("http://localhost:3000",)

    @field_validator("cors_allowed_origins")
    @classmethod
    def explicit_origins(cls, origins: tuple[str, ...]) -> tuple[str, ...]:
        for origin in origins:
            url = urlsplit(origin)
            if (
                "*" in origin
                or url.scheme not in {"http", "https"}
                or not url.hostname
                or url.username
                or url.path
                or url.query
                or url.fragment
            ):
                raise ValueError("Expected explicit HTTP origins")
        return origins


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
        env_file_encoding="utf-8-sig",
        extra="ignore",
        hide_input_in_errors=True,
    )

    app_env: str
    database_url: SecretStr
    database_admin_url: SecretStr
    redis_url: SecretStr
    redis_key_prefix: str = Field(min_length=1)
    master_encryption_key: SecretStr
    hmac_signing_secret: SecretStr
    pii_spacy_model: str
    hitl_threshold_usd: float = Field(default=10, ge=0, allow_inf_nan=False)
    hitl_ttl_minutes: int = Field(default=15, gt=0)
    mcp_upstream: str = "http://127.0.0.1:8000"
    mcp_allowlist: tuple[str, ...] = ("http://127.0.0.1:8000",)
    llm_max_tokens: int = Field(default=4096, ge=1, le=65536)
    requests_per_minute: int = Field(default=60, ge=1, le=1_000_000_000)
    daily_budget_usd: float = Field(default=100, ge=0, le=1_000_000_000)

    @field_validator("redis_url", mode="before")
    @classmethod
    def redis_uri(cls, value: str | SecretStr) -> str:
        uri = value.get_secret_value() if isinstance(value, SecretStr) else value
        # Upstash also supplies a redis-cli snippet. Never execute shell input.
        if uri.startswith("redis-cli "):
            args = shlex.split(uri)
            urls = [arg for arg in args if arg.startswith(("redis://", "rediss://"))]
            if len(urls) != 1:
                raise ValueError("Expected one Redis URI")
            uri = urls[0]
            if "--tls" in args or (urlsplit(uri).hostname or "").endswith(
                ".upstash.io"
            ):
                uri = uri.replace("redis://", "rediss://", 1)
        if (
            urlsplit(uri).scheme not in {"redis", "rediss"}
            or not urlsplit(uri).hostname
        ):
            raise ValueError("Invalid Redis URI")
        return uri


@lru_cache
def get_settings() -> Settings:
    return Settings()
