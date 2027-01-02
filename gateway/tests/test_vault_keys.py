import asyncio
import base64
import json
import os
import secrets
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from evals.offline_gateway import TENANT, offline_gateway
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import SecretStr, ValidationError
from scripts import rotate_vault_keys as cli

from app.audit.siem import binding
from app.core import keys
from app.core.aws import sign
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


def kms_response(**fields):
    return httpx.Response(200, stream=httpx.ByteStream(json.dumps(fields).encode()))


@pytest.mark.asyncio
@pytest.mark.parametrize("size,length", [(65536, 32), (65537, 32), (128, 31)])
async def test_kms_raw_limit(aws, monkeypatch, size, length):
    dek = b"a" * length
    payload = json.dumps({"Plaintext": base64.b64encode(dek).decode()}).encode()

    async def chunks():
        yield payload.ljust(size - 1)
        yield b" "

    def handle(request):
        assert request.headers["accept-encoding"] == "identity"
        return httpx.Response(200, content=chunks())

    monkeypatch.setattr(
        keys, "PublicAddressTransport", lambda **kw: httpx.MockTransport(handle)
    )
    key = keys.active(Settings(**aws))
    ctx = vault.context(TENANT, "openai")
    if size == 65536:
        assert await key.unwrap_dek(b"wrapped", ctx) == dek
    else:
        with pytest.raises(ValueError, match="^KMS key operation failed$"):
            await key.unwrap_dek(b"wrapped", ctx)


def assert_kms_failure_redacted(error, caplog, aws, *sensitive):
    assert str(error.value) == "KMS key operation failed"
    for value in (
        aws["aws_access_key_id"],
        aws["aws_secret_access_key"],
        aws["aws_session_token"],
        *sensitive,
    ):
        if value:
            assert value not in str(error.value) + caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("length", [0, 16, 31, 33, 64])
async def test_kms_invalid_dek_length(aws, monkeypatch, caplog, length):
    caplog.set_level("DEBUG")
    raw = secrets.token_hex(20)
    dek = b"z" * length
    encoded = base64.b64encode(dek).decode()
    calls = []

    def handle(request):
        calls.append(request.headers["x-amz-target"])
        return kms_response(Plaintext=encoded, Message=raw)

    monkeypatch.setattr(
        keys, "PublicAddressTransport", lambda **kw: httpx.MockTransport(handle)
    )
    with pytest.raises(ValueError) as err:
        await keys.active(Settings(**aws)).unwrap_dek(
            b"wrapped", vault.context(TENANT, "openai")
        )
    assert calls == ["TrentService.Decrypt"]
    assert_kms_failure_redacted(
        err, caplog, aws, raw, repr(dek), dek.decode(), encoded, dek.hex()
    )


@pytest.mark.asyncio
async def test_unseal_rejects_short_reader_dek(config, monkeypatch):
    cfg = Settings(**config)
    monkeypatch.setattr(vault, "get_settings", lambda: cfg)
    ctx = vault.context(TENANT, "openai")
    raw = secrets.token_hex(20)
    row = await vault.seal_bound(ctx, SecretStr(raw))
    short = AESGCM.generate_key(bit_length=128)
    nonce = os.urandom(12)
    row["sealed"] = nonce + AESGCM(short).encrypt(nonce, raw.encode(), ctx.aad())
    reader = Mock(unwrap_dek=AsyncMock(return_value=short))
    monkeypatch.setattr(vault, "reader", Mock(return_value=reader))
    with pytest.raises(InvalidTag):
        await vault.unseal_bound(ctx, row)
    reader.unwrap_dek.assert_awaited_once_with(row["wrapped_dek"], ctx)


@pytest.fixture
def contexts():
    sink = uuid4()
    return {
        "provider": vault.context(TENANT, "openai"),
        "other_provider_tenant": vault.context(uuid4(), "openai"),
        "sink_a": binding(TENANT, sink),
        "sink_b": binding(TENANT, uuid4()),
        "other_sink_tenant": binding(uuid4(), sink),
    }


RESOURCE_SWAPS = [("provider", "sink_a"), ("sink_a", "sink_b")]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "source,target", RESOURCE_SWAPS + [("sink_a", "other_sink_tenant")]
)
async def test_local_context_binding(config, monkeypatch, contexts, source, target):
    cfg = Settings(**config)
    monkeypatch.setattr(vault, "get_settings", lambda: cfg)
    secret = SecretStr(secrets.token_hex(20))
    row = await vault.seal_bound(contexts[source], secret)
    assert await vault.unseal_bound(contexts[source], row) == secret
    with pytest.raises(InvalidTag):
        await vault.unseal_bound(contexts[target], row)


@pytest.mark.asyncio
@pytest.mark.parametrize("source,target", RESOURCE_SWAPS)
async def test_legacy_context_binding(config, monkeypatch, contexts, source, target):
    cfg = Settings(**config)
    monkeypatch.setattr(vault, "get_settings", lambda: cfg)
    raw = secrets.token_hex(20)
    ctx = contexts[source]
    row = {
        "sealed": legacy(config["master_encryption_key"], ctx.legacy(), raw),
        "wrapped_dek": None,
        "kek_id": None,
        "kek_version": None,
    }
    assert await vault.unseal_bound(ctx, row) == SecretStr(raw)
    with pytest.raises(InvalidTag):
        await vault.unseal_bound(contexts[target], row)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "source,target", RESOURCE_SWAPS + [("provider", "other_provider_tenant")]
)
async def test_aws_context(aws, monkeypatch, caplog, contexts, source, target):
    caplog.set_level("DEBUG")
    rejected = []
    cfg = Settings(**aws)
    monkeypatch.setattr(vault, "get_settings", lambda: cfg)
    saved = {}
    ctx = contexts[source]
    raw = secrets.token_hex(20)

    def handle(request):
        data = json.loads(request.content)
        assert request.headers["authorization"].startswith("AWS4-HMAC-SHA256 ")
        assert request.headers["x-amz-security-token"] == aws["aws_session_token"]
        assert data["KeyId"] == aws["aws_kms_key_id"]
        if request.headers["x-amz-target"] == "TrentService.Encrypt":
            saved.update(data)
            assert data["EncryptionContext"]["tenant_id"] == str(TENANT)
            assert data["EncryptionContext"]["resource_type"] == ctx.resource_type
            assert data["EncryptionContext"]["resource_id"] == ctx.resource_id
            return kms_response(CiphertextBlob=base64.b64encode(b"wrapped").decode())
        assert request.headers["x-amz-target"] == "TrentService.Decrypt"
        if data["EncryptionContext"] != saved["EncryptionContext"]:
            rejected.append(data["EncryptionContext"])
            return httpx.Response(400, text=saved["Plaintext"] + raw)
        return kms_response(Plaintext=saved["Plaintext"])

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
    with pytest.raises(ValueError) as err:
        await vault.unseal_bound(contexts[target], row)
    assert rejected == [contexts[target].fields()]
    assert_kms_failure_redacted(
        err,
        caplog,
        aws,
        raw,
        saved["Plaintext"],
        repr(base64.b64decode(saved["Plaintext"])),
    )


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
@pytest.mark.parametrize("resource", ["provider", "siem"])
@settings(max_examples=16, deadline=None, derandomize=True)
@given(
    ids=st.lists(st.uuids(), min_size=4, max_size=4, unique=True),
    raw=st.text(
        alphabet=st.characters(min_codepoint=33, max_codepoint=126),
        min_size=12,
        max_size=64,
    ),
)
async def test_envelope_properties(resource, ids, raw):
    tenant, other, record, different = ids
    master = secrets.token_urlsafe(32)
    cfg = Settings.model_construct(master_encryption_key=SecretStr(master))
    if resource == "provider":
        ctx = vault.context(tenant, "openai")
        mismatches = (vault.context(other, "openai"), vault.context(tenant, "anthropic"))
    else:
        ctx = binding(tenant, record)
        mismatches = (binding(other, record), binding(tenant, different))
    with patch.object(vault, "get_settings", return_value=cfg):
        v1 = {
            "sealed": legacy(master, ctx.legacy(), raw),
            "wrapped_dek": None,
            "kek_id": None,
            "kek_version": None,
        }
        v2 = await vault.seal_bound(ctx, SecretStr(raw))
        for row in (v1, v2):
            assert await vault.unseal_bound(ctx, row) == SecretStr(raw)
            for wrong in mismatches:
                with pytest.raises(InvalidTag):
                    await vault.unseal_bound(wrong, row)
            tag_length = 16
            for index in (-tag_length - 1, -1):
                damaged = bytearray(row["sealed"])
                damaged[index] ^= 1
                with pytest.raises(InvalidTag):
                    await vault.unseal_bound(ctx, {**row, "sealed": bytes(damaged)})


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


def mock_rotation(monkeypatch, cfg, rows, fail_id=None):
    attempted = {}

    @asynccontextmanager
    async def session(tenant):
        assert tenant == TENANT
        staged = {}

        async def execute(statement, params):
            sql = str(statement).strip()
            if sql.startswith("SELECT id FROM"):
                if "tenant_provider_credentials" in sql:
                    return [(identity,) for identity in rows]
                return []
            identity = params["id"]
            result = Mock()
            if sql.startswith("SELECT"):
                result.mappings.return_value.one_or_none.return_value = rows[identity]
            else:
                assert sql.startswith("UPDATE tenant_provider_credentials")
                assert "key_nonce_or_version=2" in sql
                fields = ("sealed", "wrapped_dek", "kek_id", "kek_version")
                staged[identity] = {
                    **rows[identity],
                    **{name: params[name] for name in fields},
                    "key_nonce_or_version": 2,
                }
                attempted[identity] = staged[identity]
                stored = staged[identity].copy()
                if identity == fail_id:
                    stored["sealed"] = b"broken"
                result.mappings.return_value.one.return_value = stored
            return result

        yield Mock(execute=execute)
        rows.update(staged)

    monkeypatch.setattr(cli.db, "tenant_session", session)
    monkeypatch.setattr(vault, "get_settings", lambda: cfg)
    return attempted


@pytest.mark.asyncio
async def test_mixed_rotation(config, monkeypatch, capsys):
    cfg = Settings(**config)
    failed, good = uuid4(), uuid4()
    rows = {}
    raw = secrets.token_hex(20)
    for identity, resource in [(failed, "openai"), (good, "anthropic")]:
        ctx = vault.context(TENANT, resource)
        rows[identity] = {
            "resource": resource,
            "sealed": legacy(config["master_encryption_key"], ctx.legacy(), raw),
            "wrapped_dek": None,
            "kek_id": None,
            "kek_version": None,
            "key_nonce_or_version": 1,
        }
    original = rows[failed].copy()
    attempted = mock_rotation(monkeypatch, cfg, rows, failed)
    assert await cli.run(tenant_id=TENANT) == 1
    assert capsys.readouterr().out.splitlines()[-1].split() == ["2", "1", "0", "1"]
    for field in (
        "sealed",
        "wrapped_dek",
        "kek_id",
        "kek_version",
        "key_nonce_or_version",
    ):
        assert attempted[failed][field] != original[field]
        assert rows[failed][field] == original[field]
    assert rows[good]["key_nonce_or_version"] == 2
    assert rows[good]["kek_version"] == keys.active(cfg).kek_version
    assert (
        await vault.unseal_bound(vault.context(TENANT, "anthropic"), rows[good])
    ).get_secret_value() == raw


@pytest.mark.asyncio
@pytest.mark.parametrize("source", ["local_env", "aws_kms"])
async def test_rotate_to_kms(aws, monkeypatch, source):
    cfg = Settings(**aws, aws_kms_previous_key_ids="old-key")
    wrapped = {}
    calls = []

    def handle(request):
        data = json.loads(request.content)
        operation = request.headers["x-amz-target"].split(".")[-1]
        binding = (data["KeyId"], data["EncryptionContext"])
        calls.append((operation, *binding))
        if operation == "Encrypt":
            blob = base64.b64encode(os.urandom(32)).decode()
            wrapped[blob] = (binding, data["Plaintext"])
            return kms_response(CiphertextBlob=blob)
        expected, plaintext = wrapped[data["CiphertextBlob"]]
        if binding != expected:
            return httpx.Response(400)
        return kms_response(Plaintext=plaintext)

    monkeypatch.setattr(
        keys, "PublicAddressTransport", lambda **kw: httpx.MockTransport(handle)
    )
    ctx = vault.context(TENANT, "openai")
    secret = SecretStr(secrets.token_hex(20))
    old = (
        keys.KMSKey(cfg, "old-key")
        if source == "aws_kms"
        else keys.LocalKey(cfg.master_encryption_key)
    )
    original = await vault.seal_bound(ctx, secret, old)
    identity = uuid4()
    rows = {identity: dict(original, resource="openai", key_nonce_or_version=2)}
    mock_rotation(monkeypatch, cfg, rows)
    assert await cli.run(tenant_id=TENANT) == 0
    row = rows[identity]
    assert row["kek_id"] == cfg.aws_kms_key_id != old.kek_id
    assert row["kek_version"] == keys.active(cfg).kek_version != old.kek_version
    assert row["wrapped_dek"] != original["wrapped_dek"]
    assert await vault.unseal_bound(ctx, row) == secret
    other = vault.context(uuid4(), "openai")
    with pytest.raises(ValueError, match="KMS key operation failed"):
        await vault.unseal_bound(other, row)
    expected = []
    if source == "aws_kms":
        expected.extend(
            [("Encrypt", "old-key", ctx.fields()), ("Decrypt", "old-key", ctx.fields())]
        )
    assert calls == [
        *expected,
        ("Encrypt", cfg.aws_kms_key_id, ctx.fields()),
        ("Decrypt", cfg.aws_kms_key_id, ctx.fields()),
        ("Decrypt", cfg.aws_kms_key_id, ctx.fields()),
        ("Decrypt", cfg.aws_kms_key_id, other.fields()),
    ]


@pytest.mark.parametrize(
    "token,signature",
    [
        (None, "eb214b27611a767c031127f0f78839992ebd4a60e93ecdff6530f6de381eebc5"),
        (
            "test-token",
            "1a2f6070961de2497495eea3bb2a0e1a99cf4ece10150908781e2f5b0e399ca2",
        ),
    ],
)
def test_sigv4_known_answer(token, signature):
    url = httpx.URL("https://kms.us-east-1.amazonaws.com/")
    headers = {"x-amz-date": "20260101T010203Z", "host": url.host}
    names = "host;x-amz-date"
    if token:
        headers["x-amz-security-token"] = token
        names += ";x-amz-security-token"
    signed = sign(
        "POST", url, b"{}", headers, "us-east-1", "kms", "test-access", "test-secret"
    )
    assert signed["authorization"] == (
        "AWS4-HMAC-SHA256 Credential=test-access/20260101/us-east-1/kms/aws4_request, "
        f"SignedHeaders={names}, Signature={signature}"
    )
