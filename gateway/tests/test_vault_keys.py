import asyncio
import base64
import json
import os
import secrets
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from evals.offline_gateway import TENANT, offline_gateway
from pydantic import SecretStr, ValidationError
from scripts import rotate_vault_keys as cli

from app.audit.siem import binding
from app.core import keys
from app.core.config import Settings
from app.llm import vault


@pytest.fixture
def config(monkeypatch):
    for field in Settings.model_fields:
        monkeypatch.delenv(field.upper(), raising=False)
    return {
        "_env_file": None,
        "app_env": "test",
        "database_url": "offline",
        "database_admin_url": "offline",
        "redis_url": "redis://localhost",
        "redis_key_prefix": "offline:",
        "master_encryption_key": secrets.token_urlsafe(32),
        "hmac_signing_secret": secrets.token_urlsafe(32),
        "pii_spacy_model": "en_core_web_sm",
    }


@pytest.fixture
def aws(config):
    return dict(
        config,
        kms_provider="aws_kms",
        aws_kms_key_id="fixture-key",
        aws_region="us-east-1",
        aws_kms_endpoint="https://kms.invalid",
        aws_access_key_id=secrets.token_hex(10),
        aws_secret_access_key=secrets.token_hex(20),
        aws_session_token=secrets.token_urlsafe(32),
    )


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://kms.invalid",
        "https://127.0.0.1",
        "https://10.2.3.4",
        "https://169.254.169.254",
        "https://user@kms.invalid",
    ],
)
def test_bad_endpoint(aws, endpoint):
    with pytest.raises(ValidationError):
        Settings(**{**aws, "aws_kms_endpoint": endpoint})


@pytest.mark.asyncio
async def test_private_dns_blocked(aws, monkeypatch):
    monkeypatch.setattr(
        asyncio.get_running_loop(),
        "getaddrinfo",
        AsyncMock(return_value=[(0, 0, 0, "", ("10.1.2.3", 443))]),
    )
    outbound = AsyncMock()
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", outbound)
    with pytest.raises(ValueError, match="KMS key operation failed"):
        await keys.active(Settings(**aws)).wrap_dek(
            os.urandom(32), vault.context(TENANT, "openai")
        )
    outbound.assert_not_awaited()


@pytest.mark.asyncio
async def test_aws_context(aws, monkeypatch, caplog):
    cfg = Settings(**aws)
    monkeypatch.setattr(vault, "get_settings", lambda: cfg)
    saved = {}
    ctx = vault.context(TENANT, "openai")
    raw = secrets.token_hex(20)

    def handle(request):
        data = json.loads(request.content)
        assert request.headers["authorization"].startswith("AWS4-HMAC-SHA256 ")
        assert request.headers["x-amz-security-token"] == aws["aws_session_token"]
        assert data["KeyId"] == aws["aws_kms_key_id"]
        if request.headers["x-amz-target"] == "TrentService.Encrypt":
            saved.update(data)
            assert data["EncryptionContext"]["tenant_id"] == str(TENANT)
            assert data["EncryptionContext"]["resource_type"] == "provider"
            return httpx.Response(
                200, json={"CiphertextBlob": base64.b64encode(b"wrapped").decode()}
            )
        assert request.headers["x-amz-target"] == "TrentService.Decrypt"
        if data["EncryptionContext"] != saved["EncryptionContext"]:
            return httpx.Response(400, text=saved["Plaintext"] + raw)
        return httpx.Response(200, json={"Plaintext": saved["Plaintext"]})

    monkeypatch.setattr(
        keys, "PublicAddressTransport", lambda **kw: httpx.MockTransport(handle)
    )
    row = await vault.seal_bound(ctx, SecretStr(raw))
    assert (
        row["wrapped_dek"] == b"wrapped"
        and len(base64.b64decode(saved["Plaintext"])) == 32
    )
    assert raw.encode() not in row["sealed"]
    assert (await vault.unseal_bound(ctx, row)).get_secret_value() == raw
    with pytest.raises(ValueError, match="KMS key operation failed") as err:
        await vault.unseal_bound(vault.context(uuid4(), "openai"), row)
    for secret in (
        raw,
        saved["Plaintext"],
        aws["aws_secret_access_key"],
        aws["aws_session_token"],
    ):
        assert secret not in str(err.value) + caplog.text


def legacy(encoded, aad, raw):
    key = base64.urlsafe_b64decode(encoded + "=")
    dek = os.urandom(32)
    first, second = os.urandom(12), os.urandom(12)
    return (
        first
        + AESGCM(key).encrypt(first, dek, aad)
        + second
        + AESGCM(dek).encrypt(second, raw.encode(), aad)
    )


@pytest.mark.asyncio
async def test_rotation(config, monkeypatch, capsys):
    old = config["master_encryption_key"]
    cfg = Settings(**config)
    monkeypatch.setattr(vault, "get_settings", lambda: cfg)
    secret = secrets.token_urlsafe(24)
    identity = uuid4()
    profile = vault.context(TENANT, "openai")
    hook = binding(TENANT, identity)
    first = legacy(old, b"cordonplane/provider/v1/" + TENANT.bytes + b"openai", secret)
    second = legacy(
        old, b"cordonplane/siem/v1/" + TENANT.bytes + identity.bytes, secret
    )
    previous = await vault.seal_bound(profile, SecretStr(secret))
    cfg.master_encryption_key = SecretStr(secrets.token_urlsafe(32))
    for values in (old, json.dumps({"old": old})):
        cfg.master_encryption_keys_previous = SecretStr(values)
        assert (
            await vault.unseal_bound(profile, previous)
        ).get_secret_value() == secret
    version = keys.active(cfg).kek_version
    async with offline_gateway() as (_, _, engine):
        with engine.begin() as conn:
            db = conn.connection.driver_connection
            db.executescript("""
            CREATE TABLE tenant_provider_credentials(id UUIDTEXT,tenant_id UUIDTEXT,provider TEXT,encrypted_api_key BLOB,key_nonce_or_version INTEGER,wrapped_dek BLOB,kek_id TEXT,kek_version TEXT,updated_at TEXT);
            CREATE TABLE tenant_siem_sinks(id UUIDTEXT,tenant_id UUIDTEXT,encrypted_signing_secret BLOB,wrapped_dek BLOB,kek_id TEXT,kek_version TEXT,updated_at TEXT);
            """)
            db.execute(
                "INSERT INTO tenant_provider_credentials VALUES (?,?,?,?,1,NULL,NULL,NULL,NULL)",
                (str(uuid4()), str(TENANT), "openai", first),
            )
            db.execute(
                "INSERT INTO tenant_siem_sinks VALUES (?,?,?,NULL,NULL,NULL,NULL)",
                (str(identity), str(TENANT), second),
            )
        start = db.total_changes
        assert await cli.run(dry_run=True) == 0
        assert await cli.run(target_kek_version="wrong") == 2
        assert db.total_changes == start
        # A corrupt RETURNING envelope must roll back, including metadata.
        with monkeypatch.context() as patch:

            async def corrupt(*args):
                raise ValueError(secret)

            patch.setattr(keys.LocalKey, "unwrap_dek", corrupt)
            assert await cli.run() == 1
        assert (
            db.execute(
                "SELECT encrypted_api_key FROM tenant_provider_credentials"
            ).fetchone()[0]
            == first
        )
        assert (
            db.execute(
                "SELECT encrypted_signing_secret FROM tenant_siem_sinks"
            ).fetchone()[0]
            == second
        )
        assert await cli.run(tenant_id=TENANT, target_kek_version=version) == 0
        after = db.total_changes
        assert await cli.run() == 0
        assert db.total_changes == after
        cfg.master_encryption_keys_previous = SecretStr("")
        wrapped = []
        for ctx, sql in [
            (
                profile,
                "SELECT encrypted_api_key,wrapped_dek,kek_id,kek_version FROM tenant_provider_credentials",
            ),
            (
                hook,
                "SELECT encrypted_signing_secret,wrapped_dek,kek_id,kek_version FROM tenant_siem_sinks",
            ),
        ]:
            row = dict(
                zip(
                    ("sealed", "wrapped_dek", "kek_id", "kek_version"),
                    db.execute(sql).fetchone(),
                    strict=True,
                )
            )
            assert row["kek_version"] == version
            assert (await vault.unseal_bound(ctx, row)).get_secret_value() == secret
            wrapped.append(row["wrapped_dek"])
            with pytest.raises(InvalidTag):
                await vault.unseal_bound(
                    keys.Context(uuid4(), ctx.resource_type, ctx.resource_id), row
                )
        assert wrapped[0] != wrapped[1]
        out, err = capsys.readouterr()
        assert "scanned rotated skipped failed" in out
        assert out.splitlines()[-1].split() == ["2", "0", "2", "0"]
        for value in (
            secret,
            old,
            repr(wrapped[0]),
            repr(wrapped[1]),
            cfg.master_encryption_key.get_secret_value(),
        ):
            assert value not in out + err
