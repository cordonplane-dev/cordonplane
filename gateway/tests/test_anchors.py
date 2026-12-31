from uuid import UUID, uuid4

import httpx
import pytest
from evals.offline_gateway import ADMIN, TENANT, USER, offline_gateway
from pydantic import ValidationError
from scripts import anchor_audit_heads
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.admin import router
from app.audit.anchors import AnchorMismatch, LocalFileSink, SinkUnavailable
from app.audit.checkpoints import inspect_chain
from app.audit.s3 import S3Sink
from app.audit.writer import append_audit_event
from app.core import db
from app.core.config import Settings
from app.core.db import tenant_session

BASE = "/v1/admin/audit"
pytestmark = pytest.mark.asyncio


async def add_event():
    return await append_audit_event(
        TENANT,
        actor_id="reader",
        tool_name="fixture",
        decision="allow",
        payload={"private": "never stored"},
    )


async def test_disabled(tmp_path):
    async with offline_gateway() as (api, _, _):
        assert (await api.post(BASE + "/anchor", headers=ADMIN)).status_code == 409
        assert (await api.get(BASE + "/anchors", headers=USER)).status_code == 403
        assert (await api.post(BASE + "/anchor", headers=USER)).status_code == 403
        assert (await api.get(BASE + "/anchors", headers=ADMIN)).json() == []
        assert not list(tmp_path.iterdir())


async def test_external_tail_and_retries(tmp_path):
    async with offline_gateway(anchor_dir=tmp_path) as (api, _, engine):
        assert (await api.post(BASE + "/anchor", headers=ADMIN)).status_code == 409
        await add_event()
        first = (await api.post(BASE + "/anchor", headers=ADMIN)).json()
        assert first["anchored_seq"] == 1
        assert (await api.post(BASE + "/anchor", headers=ADMIN)).json() == first
        await add_event()
        report = (await api.post(BASE + "/verify", headers=ADMIN)).json()
        assert report["verified"] and report["anchor_status"] == "verified"
        second = (await api.post(BASE + "/anchor", headers=ADMIN)).json()
        assert second["anchored_seq"] == 2
        assert (
            await api.get(BASE + "/anchors?limit=1&offset=1", headers=ADMIN)
        ).json() == [first]
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_events WHERE seq=2"))
            conn.execute(text("DELETE FROM audit_chain_anchors"))
        report = (await api.post(BASE + "/verify", headers=ADMIN)).json()
        assert not report["verified"] and report["tail_truncation_detected"]
        assert (
            report["anchor_status"] == "tail_truncated"
            and report["status"] == "tampered"
        )
        assert (await api.post(BASE + "/anchor", headers=ADMIN)).status_code == 409


async def test_corrupt_checkpoint_and_missing_file(tmp_path):
    async with offline_gateway(anchor_dir=tmp_path) as (api, _, engine):
        await add_event()
        receipt = (await api.post(BASE + "/anchor", headers=ADMIN)).json()
        path = tmp_path / receipt["external_ref"]
        data = path.read_text()
        assert "never stored" not in data
        path.write_text(data.replace(receipt["checkpoint_signature"], "0" * 64))
        report = (await api.post(BASE + "/verify", headers=ADMIN)).json()
        assert not report["verified"] and report["anchor_mismatch"]
        assert report["anchor_status"] == "mismatch"
        assert (await api.post(BASE + "/anchor", headers=ADMIN)).status_code == 409
        path.write_text(data)
        with engine.begin() as conn:
            conn.execute(text("UPDATE audit_events SET event_hash=:h"), {"h": "0" * 64})
        assert (await api.post(BASE + "/verify", headers=ADMIN)).json()[
            "anchor_mismatch"
        ]
        path.unlink()
        report = (await api.post(BASE + "/verify", headers=ADMIN)).json()
        assert report["anchor_status"] == "sink_unavailable" and not report["verified"]


async def test_file_tenant_binding(tmp_path):
    async with offline_gateway(anchor_dir=tmp_path):
        sink = LocalFileSink(router.get_settings())
        item = sink.sign(TENANT, 3, "a" * 64)
        assert await sink.publish(item) == item
        assert await sink.read_latest_checkpoint(TENANT) == item
        assert await sink.read_latest_checkpoint(UUID(int=2)) is None
        with pytest.raises(AnchorMismatch):
            sink.decode(UUID(int=2), item.ref, item.encoded())


def object_settings(**extra):
    return Settings(
        _env_file=None,
        app_env="test",
        database_url="offline",
        database_admin_url="offline",
        redis_url="redis://localhost",
        redis_key_prefix="offline:",
        master_encryption_key="fixture",
        hmac_signing_secret="only-testing",
        pii_spacy_model="fixture",
        audit_anchor_backend="s3_compatible",
        audit_anchor_s3_bucket="fixture-bucket",
        audit_anchor_s3_access_key_id="fixture-id",
        audit_anchor_s3_secret_access_key="fixture-value",
        **extra,
    )


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://objects.example",
        "https://localhost",
        "https://[::1]",
        "https://169.254.169.254",
        "https://user@host.example",
        "https://objects.example/path",
    ],
)
async def test_invalid_endpoint(endpoint):
    with pytest.raises(ValidationError):
        object_settings(audit_anchor_s3_endpoint=endpoint)


@pytest.mark.parametrize("lock", [False, True])
async def test_object_store(lock):
    cfg = object_settings(
        audit_anchor_s3_endpoint="https://objects.example",
        audit_anchor_s3_lock_mode="COMPLIANCE" if lock else "none",
        audit_anchor_s3_retention_days=30 if lock else 0,
    )
    objects = {}
    calls = []

    def handle(req):
        calls.append(req.method)
        assert req.headers["accept-encoding"] == "identity"
        assert "accept-encoding" not in req.headers["authorization"]
        assert req.url.host == "objects.example"
        assert req.headers["authorization"].startswith(
            "AWS4-HMAC-SHA256 Credential=fixture-id/"
        )
        assert "fixture-value" not in str(req.headers)
        assert req.url.path.startswith("/fixture-bucket")
        if req.method == "PUT":
            assert req.headers["if-none-match"] == "*"
            assert ("x-amz-object-lock-mode" in req.headers) == lock
            if lock:
                assert req.headers["x-amz-object-lock-mode"] == "COMPLIANCE"
                assert "x-amz-checksum-sha256" in req.headers
                assert req.headers["x-amz-object-lock-retain-until-date"].endswith("Z")
            if req.url.path in objects:
                return httpx.Response(412)
            objects[req.url.path] = req.content
            return httpx.Response(200, stream=httpx.ByteStream(b""))
        if req.url.query:
            assert req.url.params["prefix"] == f"anchors/v1/{TENANT}/"
            assert req.url.params["max-keys"] == "1"
            entry = (
                f"<Contents><Key>{min(objects).removeprefix('/fixture-bucket/')}</Key></Contents>"
                if objects
                else "<KeyCount>0</KeyCount>"
            )
            return httpx.Response(
                200,
                stream=httpx.ByteStream(
                    f'<ListBucketResult xmlns="urn:fixture">{entry}</ListBucketResult>'.encode()
                ),
            )
        return httpx.Response(200, stream=httpx.ByteStream(objects[req.url.path]))

    sink = S3Sink(cfg, transport=httpx.MockTransport(handle))
    assert await sink.read_latest_checkpoint(TENANT) is None
    older = sink.sign(TENANT, 1, "b" * 64)
    newer = sink.sign(TENANT, 20, "a" * 64)
    assert await sink.publish(newer) == newer
    assert await sink.publish(older) == older
    assert await sink.publish(sink.sign(TENANT, 20, "a" * 64)) == newer
    assert await sink.read_latest_checkpoint(TENANT) == newer
    assert calls.count("PUT") == 3
    objects[min(objects)] = b"broken"
    with pytest.raises(AnchorMismatch):
        await sink.read_latest_checkpoint(TENANT)


@pytest.mark.parametrize(
    "extra", ["<!DOCTYPE ListBucketResult>", "<x>" * 17 + "</x>" * 17, "<x/>" * 257]
)
async def test_unsafe_listing_rejected(extra):
    cfg = object_settings(audit_anchor_s3_endpoint="https://objects.example")
    listing = "<ListBucketResult><KeyCount>0</KeyCount>" + extra + "</ListBucketResult>"
    if extra.startswith("<!"):
        listing = extra + "<ListBucketResult><KeyCount>0</KeyCount></ListBucketResult>"
    transport = httpx.MockTransport(
        lambda _: httpx.Response(200, stream=httpx.ByteStream(listing.encode()))
    )
    with pytest.raises(SinkUnavailable):
        await S3Sink(cfg, transport=transport).read_latest_checkpoint(TENANT)


async def test_storage_redirect_blocked():
    cfg = object_settings(audit_anchor_s3_endpoint="https://objects.example")
    requests = []

    def redirect(req):
        requests.append(req)
        return httpx.Response(307, headers={"location": "https://other.example"})

    sink = S3Sink(cfg, transport=httpx.MockTransport(redirect))
    with pytest.raises(SinkUnavailable):
        await sink.read_latest_checkpoint(TENANT)
    assert len(requests) == 1


@pytest.mark.integration
async def test_anchor_rls(isolated_gateway, tmp_path, monkeypatch):
    owner, schema = isolated_gateway
    a, b = uuid4(), uuid4()
    async with owner.begin() as conn:
        await conn.execute(text(f"SET LOCAL search_path TO {schema}"))
        for tenant in (a, b):
            await conn.execute(
                text("INSERT INTO tenants(id,name,slug) VALUES (:id,'fixture',:slug)"),
                {"id": tenant, "slug": str(tenant)},
            )
    statement = text("""INSERT INTO audit_chain_anchors(id,tenant_id,anchored_seq,chain_head_hash,
        checkpoint_signature,storage_backend,external_ref,status)
        VALUES (:id,:tenant,1,:digest,:digest,'local_file','fixture','published')""")
    async with tenant_session(a) as session:
        assert await session.scalar(text("SELECT current_user")) == "cordon_app"
        await session.execute(
            statement, {"id": uuid4(), "tenant": a, "digest": "a" * 64}
        )
        assert (
            await session.scalar(text("SELECT count(*) FROM audit_chain_anchors")) == 1
        )
        assert not await session.scalar(
            text(
                "SELECT has_table_privilege(current_user,'audit_chain_anchors','DELETE') OR has_table_privilege(current_user,'audit_chain_anchors','UPDATE')"
            )
        )
    async with tenant_session(b) as session:
        assert (
            await session.scalar(text("SELECT count(*) FROM audit_chain_anchors")) == 0
        )
    with pytest.raises(DBAPIError) as denied:
        async with tenant_session(b) as session:
            await session.execute(
                statement, {"id": uuid4(), "tenant": a, "digest": "b" * 64}
            )
    assert denied.value.orig.sqlstate == "42501"
    # Exercise the real batch path with a disposable PostgreSQL schema and files.
    settings = router.get_settings().model_copy(
        update={
            "audit_anchor_backend": "local_file",
            "audit_anchor_local_dir": tmp_path,
        }
    )
    monkeypatch.setattr(anchor_audit_heads, "get_settings", lambda: settings)
    monkeypatch.setattr(anchor_audit_heads, "session_factory", db.session_factory)
    await append_audit_event(
        b, actor_id="fixture", tool_name="fixture", decision="allow", payload={}
    )
    async with owner.begin() as conn:
        await conn.execute(text(f"SET LOCAL search_path TO {schema}"))
        await conn.execute(
            text("UPDATE tenants SET status='inactive' WHERE id=:a"), {"a": a}
        )
    assert await anchor_audit_heads.run() == 0
    assert await anchor_audit_heads.run() == 0
    assert (await inspect_chain(b, LocalFileSink(settings))).anchor_status == "verified"


@pytest.mark.parametrize("size", [65536, 65537])
async def test_s3_raw_limit(size):
    cfg = object_settings(audit_anchor_s3_endpoint="https://objects.example")

    async def chunks():
        yield b"x" * 65535
        yield b"x" * (size - 65535)

    def handle(request):
        assert request.headers["accept-encoding"] == "identity"
        return httpx.Response(
            200, content=chunks(), headers={"content-encoding": "gzip"}
        )

    sink = S3Sink(cfg, transport=httpx.MockTransport(handle))
    if size == 65536:
        assert await sink._request("GET", "/fixture") == b"x" * size
    else:
        with pytest.raises(SinkUnavailable):
            await sink._request("GET", "/fixture")
