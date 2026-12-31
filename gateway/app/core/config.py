import base64
import ipaddress
import json
import re
import shlex
from functools import lru_cache
from pathlib import Path
from typing import Literal, Self
from urllib.parse import parse_qs, urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ENV_FILE = Path(__file__).resolve().parents[3] / ".env"


class CorsSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
        env_file_encoding="utf-8-sig",
        extra="ignore",
        hide_input_in_errors=True,
    )
    app_env: str = "development"
    pii_spacy_model: str = "en_core_web_sm"
    otel_exporter_otlp_endpoint: str = ""
    otel_service_name: str = "cordonplane-gateway"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["json", "text"] = "json"
    metrics_auth_token: SecretStr = SecretStr("")
    cors_allowed_origins: tuple[str, ...] = ("http://localhost:3000",)

    @property
    def production(self) -> bool:
        return self.app_env.strip().lower() == "production"

    @field_validator("cors_allowed_origins")
    @classmethod
    def explicit_origins(cls, origins: tuple[str, ...]) -> tuple[str, ...]:
        if not origins:
            raise ValueError("At least one explicit origin is required")
        for origin in origins:
            url = urlsplit(origin)
            if (
                "*" in origin
                or url.scheme not in {"http", "https"}
                or not url.hostname
                or url.username is not None
                or url.port == 0
                or any(c.isspace() for c in origin)
                or url.path
                or url.query
                or url.fragment
            ):
                raise ValueError("Expected explicit HTTP origins")
        return origins


def strong_key(value: SecretStr, *, master: bool) -> bytes:
    raw = value.get_secret_value()
    if re.search(
        r"placeholder|replace|example|changeme|your[_-]|password", raw, re.IGNORECASE
    ):
        raise ValueError("Replace placeholder secrets")
    if not master and re.fullmatch("[0-9a-fA-F]{64}", raw):
        key = bytes.fromhex(raw)
    else:
        key = base64.b64decode(
            raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True
        )
    if len(key) != 32 or len(set(key)) < 16:
        raise ValueError("Use independent random 32-byte keys")
    return key


def check_origin(origin: str, private: bool) -> None:
    url = urlsplit(origin)
    host = (url.hostname or "").rstrip(".")
    if (
        not host
        or url.port == 0
        or url.username is not None
        or url.path
        or any(c in origin for c in "*?#\\%")
        or any(c.isspace() for c in origin)
        or url.scheme not in {"https", "http"}
    ):
        raise ValueError("Expected a trusted upstream origin")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", host):
            raise ValueError("Invalid host") from None
        internal = (
            "." not in host
            or host.endswith((".localhost", ".local", ".internal"))
            or host.split(".")[-1].isdigit()
        )
    else:
        internal = not ip.is_global or ip.is_multicast
    if internal and not private:
        raise ValueError("Private upstream requires explicit opt-in")
    if url.scheme != "https" and not (internal and private):
        raise ValueError("Public origins must use HTTPS")


class Settings(CorsSettings):
    app_env: str = Field(...)
    database_url: SecretStr
    database_admin_url: SecretStr
    redis_url: SecretStr
    redis_key_prefix: str = Field(min_length=1)
    master_encryption_key: SecretStr = SecretStr("")
    master_encryption_keys_previous: SecretStr = SecretStr("")
    kms_provider: Literal["local_env", "aws_kms"] = "local_env"
    aws_kms_key_id: str = ""
    aws_region: str = ""
    aws_kms_endpoint: str = ""
    aws_kms_previous_key_ids: str = ""
    aws_access_key_id: SecretStr = SecretStr("")
    aws_secret_access_key: SecretStr = SecretStr("")
    aws_session_token: SecretStr = SecretStr("")
    hmac_signing_secret: SecretStr
    pii_spacy_model: str = Field(...)
    pii_batching_enabled: bool = False
    hitl_threshold_usd: float = Field(default=10, ge=0, allow_inf_nan=False)
    hitl_ttl_minutes: int = Field(default=15, gt=0)
    mcp_upstream: str = "http://127.0.0.1:8000"
    mcp_allowlist: tuple[str, ...] = ("http://127.0.0.1:8000",)
    allow_private_upstreams: bool = False
    audit_anchor_backend: Literal["none", "local_file", "s3_compatible"] = "none"
    audit_anchor_local_dir: Path = ENV_FILE.parent / ".audit-anchors"
    audit_anchor_s3_endpoint: str = ""
    audit_anchor_s3_bucket: str = ""
    audit_anchor_s3_region: str = "auto"
    audit_anchor_s3_access_key_id: SecretStr = SecretStr("")
    audit_anchor_s3_secret_access_key: SecretStr = SecretStr("")
    audit_anchor_s3_lock_mode: Literal["none", "GOVERNANCE", "COMPLIANCE"] = "none"
    audit_anchor_s3_retention_days: int = Field(default=0, ge=0, le=36500)
    llm_max_tokens: int = Field(default=4096, ge=1, le=65536)
    requests_per_minute: int = Field(default=60, ge=1, le=1_000_000_000)
    oidc_preauth_enabled: bool = True
    oidc_preauth_max_requests: int = Field(default=60, ge=1, le=1_000_000)
    oidc_preauth_window_seconds: int = Field(default=60, ge=1, le=3600)
    trust_proxy_headers: bool = Field(
        default=False,
        description=(
            "Enable only behind one trusted proxy that overwrites X-Forwarded-For "
            "with one client IP and prevents direct access to the gateway."
        ),
    )
    daily_budget_usd: float = Field(default=100, ge=0, le=1_000_000_000)

    @model_validator(mode="after")
    def kms_settings(self) -> Self:
        if self.kms_provider == "local_env" and not self.master_encryption_key:
            raise ValueError("Missing local master key")
        if self.kms_provider == "aws_kms" or self.aws_kms_previous_key_ids:
            ids = (
                self.aws_kms_previous_key_ids.split(",")
                if self.aws_kms_previous_key_ids
                else []
            )
            if self.kms_provider == "aws_kms":
                ids.append(self.aws_kms_key_id)
            if not all(
                re.fullmatch(
                    r"(?:arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/)?[A-Za-z0-9-]+",
                    k.strip(),
                )
                for k in ids
            ):
                raise ValueError("Use immutable KMS key IDs or key ARNs")
            if (
                not re.fullmatch(r"[a-z0-9-]+", self.aws_region)
                or not self.aws_access_key_id.get_secret_value().strip()
                or not self.aws_secret_access_key.get_secret_value().strip()
            ):
                raise ValueError("Missing AWS region or credentials")
            if self.aws_kms_endpoint:
                check_origin(self.aws_kms_endpoint, self.allow_private_upstreams)
                if not self.aws_kms_endpoint.startswith("https://"):
                    raise ValueError("KMS requires HTTPS")
        for previous in self.previous_keys():
            if self.production and strong_key(previous, master=True) == strong_key(
                self.hmac_signing_secret, master=False
            ):
                raise ValueError("Keys must be independent")
        return self

    def previous_keys(self) -> list[SecretStr]:
        raw = self.master_encryption_keys_previous.get_secret_value().strip()
        if not raw:
            return []
        try:
            values = (
                list(json.loads(raw).values())
                if raw.startswith("{")
                else raw.split(",")
            )
            if (
                not values
                or len(values) > 32
                or not all(isinstance(v, str) and v.strip() for v in values)
            ):
                raise ValueError
            return [SecretStr(v.strip()) for v in values]
        except (ValueError, AttributeError, RecursionError):
            raise ValueError("Invalid previous key list") from None

    @model_validator(mode="after")
    def anchor_settings(self) -> Self:
        if self.audit_anchor_backend == "s3_compatible":
            check_origin(self.audit_anchor_s3_endpoint, private=False)
            if not re.fullmatch(
                r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", self.audit_anchor_s3_bucket
            ):
                raise ValueError("Invalid anchor bucket")
            if not re.fullmatch(r"[a-z0-9-]+", self.audit_anchor_s3_region):
                raise ValueError("Invalid anchor region")
            if (
                not self.audit_anchor_s3_access_key_id
                or not self.audit_anchor_s3_secret_access_key
            ):
                raise ValueError("Missing anchor credentials")
            if (self.audit_anchor_s3_lock_mode != "none") != bool(
                self.audit_anchor_s3_retention_days
            ):
                raise ValueError("Set both Object Lock mode and retention days")
        if (
            self.audit_anchor_backend != "none"
            and not self.hmac_signing_secret.get_secret_value().strip()
        ):
            raise ValueError("Signing key required for anchoring")
        return self

    @model_validator(mode="after")
    def production_guards(self) -> Self:
        if not self.production:
            return self
        if (
            not {"cors_allowed_origins", "mcp_upstream", "mcp_allowlist"}
            <= self.model_fields_set
        ):
            raise ValueError("Configure explicit production CORS and MCP origins")
        for origin in self.cors_allowed_origins:
            check_origin(origin, False)
        if self.mcp_upstream not in self.mcp_allowlist:
            raise ValueError("MCP upstream missing from allowlist")
        for origin in self.mcp_allowlist:
            check_origin(origin, self.allow_private_upstreams)
        signing = strong_key(self.hmac_signing_secret, master=False)
        if (
            self.master_encryption_key
            and strong_key(self.master_encryption_key, master=True) == signing
        ):
            raise ValueError("Keys must be independent")
        for connection in (self.database_url, self.database_admin_url):
            parsed = urlsplit(connection.get_secret_value())
            query = parse_qs(parsed.query, keep_blank_values=True)
            if (
                parsed.scheme != "postgresql+asyncpg"
                or not parsed.hostname
                or query.get("ssl") not in (["require"], ["verify-ca"], ["verify-full"])
                or "sslmode" in query
            ):
                raise ValueError("PostgreSQL requires TLS")
        if not self.redis_url.get_secret_value().startswith("rediss://"):
            raise ValueError("Redis requires TLS")
        return self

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
