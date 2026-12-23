import base64
import json
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from cryptography.exceptions import InvalidTag
from evals.offline_gateway import ADMIN, TENANT, USER, offline_gateway
from pydantic import SecretStr
from sqlalchemy import text
from starlette.requests import ClientDisconnect

from app.audit.hash_chain import verify_chain
from app.budget import enforcer
from app.core import db
from app.core.config import get_settings
from app.llm import request, router, upstream, vault
from app.llm.billing import Meter, cost
from app.middleware.auth import Principal

pytestmark = pytest.mark.asyncio
VAULT = "/v1/admin/providers"
CHAT = "/v1/chat/completions"
MESSAGES = "/v1/messages"
SECRET = "synthetic-provider-value"
BODY = {
    "model": "gpt-4o-mini",
    "max_tokens": 128,
    "messages": [{"role": "user", "content": "Send to alice@example.com"}],
}


@pytest_asyncio.fixture
async def local(monkeypatch):
    async with offline_gateway() as (api, _, engine):
        settings = enforcer.get_settings()
        settings.master_encryption_key = SecretStr(
            base64.urlsafe_b64encode(bytes(range(32))).decode()
        )
        for mod in (vault, request, router):
            monkeypatch.setattr(mod, "get_settings", lambda: settings)
        with engine.begin() as conn:
            conn.execute(
                text("""
                CREATE TABLE tenant_provider_credentials (
                id UUIDTEXT PRIMARY KEY,tenant_id UUIDTEXT,provider TEXT,key_label TEXT,
                encrypted_api_key BLOB,wrapped_dek BLOB,kek_id TEXT,kek_version TEXT,key_nonce_or_version INTEGER,key_last4 TEXT,
                upstream_base_url TEXT,is_active BOOLVAL DEFAULT 1,
                created_at DATETIMEVAL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIMEVAL DEFAULT CURRENT_TIMESTAMP, UNIQUE(tenant_id,provider))
            """)
            )

        def block():
            pytest.fail("Unexpected outbound HTTP request")

        monkeypatch.setattr(upstream, "client", block)
        yield api, engine, enforcer.redis_client()


async def configure(api, provider="openai"):
    response = await api.post(
        VAULT, headers=ADMIN, json={"api_key": SECRET, "provider": provider}
    )
    assert response.status_code == 201
    assert SECRET not in response.text and response.json()["key_last4"] == SECRET[-4:]
    return response.json()["id"]


async def policy(api, effect="allow", expression='action_type == "llm_invoke"'):
    result = await api.post(
        "/v1/admin/policies",
        headers=ADMIN,
        json={"name": "test-" + effect, "cel_expression": expression, "effect": effect},
    )
    assert result.status_code == 201


async def test_envelope_and_admin(local, caplog):
    api, engine, _ = local
    assert (await api.get(VAULT, headers=USER)).status_code == 403
    identity = await configure(api)
    with engine.begin() as conn:
        envelope = dict(
            conn.execute(
                text(
                    "SELECT encrypted_api_key AS sealed,wrapped_dek,kek_id,kek_version FROM tenant_provider_credentials"
                )
            )
            .mappings()
            .one()
        )
    assert SECRET.encode() not in envelope["sealed"]
    assert (
        await vault.unseal_bound(vault.context(TENANT, "openai"), envelope)
    ).get_secret_value() == SECRET
    for tenant, provider in ((uuid4(), "openai"), (TENANT, "anthropic")):
        with pytest.raises(InvalidTag):
            await vault.unseal_bound(vault.context(tenant, provider), envelope)
    with pytest.raises(InvalidTag):
        value = envelope["sealed"]
        await vault.unseal_bound(
            vault.context(TENANT, "openai"),
            {**envelope, "sealed": value[:-1] + bytes([value[-1] ^ 1])},
        )
    assert await configure(api) == identity
    path = VAULT + "/" + identity
    rotated = await api.patch(
        path, headers=ADMIN, json={"is_active": False, "api_key": SECRET + "-new"}
    )
    assert rotated.json()["is_active"] is False
    assert (await api.post(CHAT, headers=USER, json=BODY)).status_code == 404
    assert (
        await api.patch(path, headers=ADMIN, json={"is_active": True})
    ).status_code == 200
    listed = await api.get(VAULT, headers=ADMIN)
    assert listed.json()[0]["key_last4"] == "-new"
    assert "encrypted_api_key" not in listed.text
    assert (await api.delete(path, headers=ADMIN)).status_code == 204
    assert (await api.get(VAULT, headers=ADMIN)).json() == []
    audit = await api.get("/v1/admin/audit", headers=ADMIN)
    assert SECRET not in listed.text + rotated.text + audit.text + caplog.text
    assert {r["tool_name"] for r in audit.json()} >= {
        "provider_create",
        "provider_rotate",
        "provider_delete",
    }


@pytest.mark.parametrize(
    "origin",
    [
        "http://api.openai.com",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://169.254.169.254",
        "https://api.openai.com@localhost",
        "https://api.anthropic.com",
    ],
)
async def test_ssrf(local, origin):
    api, _, _ = local
    response = await api.post(
        VAULT,
        headers=ADMIN,
        json={"provider": "openai", "api_key": SECRET, "upstream_base_url": origin},
    )
    assert response.status_code == 422 and SECRET not in response.text


async def test_guardrails(local, monkeypatch):
    api, _, budget = local
    assert (
        await api.post(
            CHAT, headers={"Authorization": "Bearer sk-" + SECRET}, json=BODY
        )
    ).status_code == 401
    await configure(api)
    for bad in ({"stream": 1}, {"max_tokens": 100000}, {"n": 2}, {"model": ""}):
        assert (await api.post(CHAT, headers=USER, json=BODY | bad)).status_code == 422
    assert (await api.post(CHAT, headers=USER, json=BODY)).status_code == 403
    await policy(api)
    await policy(
        api,
        "deny",
        'provider=="openai" && !stream && model=="gpt-4o-mini" && estimated_tokens>0 && redaction_counts["EMAIL_ADDRESS"]>0',
    )
    denied = await api.post(CHAT, headers=USER, json=BODY)
    assert denied.status_code == 403 and denied.json()["detail"] == "matched_deny"
    assert budget.spent == 0

    async def unavailable(*args):
        raise OSError

    monkeypatch.setattr(budget, "eval", unavailable)
    assert (
        await api.post(CHAT, headers=USER, json=BODY | {"model": "other"})
    ).status_code == 503


class Fragments(httpx.AsyncByteStream):
    def __init__(self, frames, fail=False):
        self.frames = frames
        self.fail = fail

    async def __aiter__(self):
        for frame in self.frames:
            yield frame[:3]
            yield frame[3:]
        if self.fail:
            raise httpx.ReadError(SECRET)


def mock(monkeypatch, handler):
    monkeypatch.setattr(
        upstream,
        "client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


@pytest.mark.parametrize("provider,path", [("openai", CHAT), ("anthropic", MESSAGES)])
@pytest.mark.parametrize("stream", [False, True])
async def test_proxy(local, monkeypatch, provider, path, stream, caplog):
    api, engine, budget = local
    await configure(api, provider)
    await policy(api)
    record = []
    usage = (
        {"prompt_tokens": 10, "completion_tokens": 5}
        if provider == "openai"
        else {"input_tokens": 10, "output_tokens": 5}
    )
    result = {"id": "answer", "usage": usage}
    frames = (
        [
            b'data: {"usage":{"prompt_tokens":10,"completion_tokens":5}}\n\n',
            b"data: [DONE]\n\n",
        ]
        if provider == "openai"
        else [
            b'event: message_start\r\ndata: {"type":"message_start","message":{"usage":{"input_tokens":10,"output_tokens":0}}}\r\n\r\n',
            b'data: {"type":"message_delta","usage":{"output_tokens":5}}\n\n',
            b'data: {"type":"message_stop"}\n\n',
        ]
    )

    def handler(req):
        record.append(
            (req.url, dict(req.headers), json.loads(req.content), budget.spent)
        )
        if stream:
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=Fragments(frames),
            )
        return httpx.Response(200, json=result)

    mock(monkeypatch, handler)
    model = "gpt-4o-mini" if provider == "openai" else "claude-3-5-sonnet-20241022"
    body = BODY | {
        "model": model,
        "stream": stream,
        "messages": [
            *BODY["messages"],
            {
                "role": "user",
                "content": [{"type": "text", "text": "mail alice@example.com"}],
            },
        ],
    }
    response = await api.post(path, headers=USER, json=body)
    assert response.status_code == 200
    url, headers, payload, reserved = record[0]
    assert str(url) == vault.ORIGINS[provider] + path
    assert "alice@example.com" not in json.dumps(payload)
    assert payload["messages"][1]["content"][0]["type"] == "text"
    if provider == "openai":
        assert headers["authorization"] == "Bearer " + SECRET
        if stream:
            assert payload["stream_options"]["include_usage"]
    else:
        assert (
            headers["x-api-key"] == SECRET
            and headers["anthropic-version"] == "2023-06-01"
        )
    if stream:
        assert response.content == b"".join(frames)
    else:
        assert response.json() == result
    assert budget.spent == cost(provider, model, 10, 5) < reserved
    assert budget.requests == 1
    audit = await api.get("/v1/admin/audit", headers=ADMIN)
    assert SECRET not in response.text + audit.text + caplog.text
    assert "alice@example.com" not in audit.text
    metrics = audit.json()[0]["llm_usage"]
    assert metrics["input_tokens"] == 10 and metrics["output_tokens"] == 5
    assert metrics["redaction_counts"]["EMAIL_ADDRESS"] == 2
    with engine.begin() as conn:
        chain = [
            dict(r)
            for r in conn.execute(
                text("SELECT * FROM audit_events ORDER BY seq")
            ).mappings()
        ]
    assert verify_chain(chain, b"synthetic-only")
    chain[-1]["llm_usage"]["output_tokens"] = 99
    assert not verify_chain(chain, b"synthetic-only")


async def test_errors(local, monkeypatch, caplog):
    api, _, budget = local
    await configure(api)
    await policy(api)
    mock(monkeypatch, lambda req: httpx.Response(401, text=SECRET))
    response = await api.post(CHAT, headers=USER, json=BODY)
    assert (
        response.status_code == 502
        and SECRET not in response.text
        and budget.spent == 0
    )
    mock(
        monkeypatch,
        lambda req: httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=Fragments([b'data: {"choices":[]}\n\n'], True),
        ),
    )
    interrupted = await api.post(CHAT, headers=USER, json=BODY | {"stream": True})
    assert (
        "event: error" in interrupted.text
        and SECRET not in interrupted.text + caplog.text
    )
    events = (await api.get("/v1/admin/audit", headers=ADMIN)).json()
    assert events[0]["decision"] == "upstream_error"
    assert 0 < budget.spent == round(events[0]["llm_usage"]["cost_usd"] * 1e6)
    assert (await api.post("/v1/admin/audit/verify", headers=ADMIN)).json()[
        "status"
    ] == "valid"


async def test_disconnect(local):
    api, _, budget = local
    meter = Meter(
        Principal(TENANT, "reader", "reader"),
        "openai",
        "gpt-4o-mini",
        True,
        input_bound=100,
        output_bound=500,
    )
    meter.reservation = await enforcer.reserve(TENANT, 0.001)
    connection = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200))
    )
    response = httpx.Response(200, stream=Fragments([b'data: {"choices":[]}\n\n']))
    relay = upstream.Relay(response, connection, meter, SecretStr(SECRET))

    async def send(message):
        if message["type"] == "http.response.body":
            raise OSError

    with pytest.raises(ClientDisconnect):
        await relay({"type": "http", "asgi": {"spec_version": "2.4"}}, None, send)
    assert response.is_closed and connection.is_closed and 0 < budget.spent < 1000
    assert (await api.post("/v1/admin/audit/verify", headers=ADMIN)).json()[
        "status"
    ] == "valid"


async def test_tool_calls_and_stream_options(local, monkeypatch):
    api, _, _ = local
    await configure(api)
    await policy(api)
    sent = []

    def handler(req):
        sent.append(json.loads(req.content))
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=Fragments([b"data: [DONE]\n\n"]),
        )

    mock(monkeypatch, handler)
    payload = BODY | {
        "stream": True,
        "stream_options": {"include_usage": False},
        "messages": [
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "type": "function",
                        "id": "call_1",
                        "function": {
                            "name": "lookup",
                            "arguments": json.dumps(
                                {"email": "alice@example.com", "password": SECRET}
                            ),
                        },
                    }
                ],
            }
        ],
    }
    result = await api.post(
        CHAT, headers={"Authorization": "Bearer fixture-reader"}, json=payload
    )
    assert result.status_code == 200
    tool = sent[0]["messages"][0]["tool_calls"][0]
    assert tool["id"] == "call_1" and tool["function"]["name"] == "lookup"
    values = json.loads(tool["function"]["arguments"])
    assert "alice@example.com" not in str(values) and SECRET not in str(values)
    assert sent[0]["stream_options"] == {"include_usage": False}


async def test_public_transport_pins_tls(monkeypatch):
    import asyncio

    address = "127.0.0.1"

    async def resolve(*args, **kwargs):
        return [(None, None, None, None, (address, 443))]

    async def capture(self, req):
        assert req.url.host == "1.1.1.1"
        assert req.headers["Host"] == req.extensions["sni_hostname"] == "api.openai.com"
        return httpx.Response(200)

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", capture)
    async with upstream.client() as connection:
        with pytest.raises(ValueError, match="Non-public"):
            await connection.post(vault.ORIGINS["openai"] + CHAT)
        address = "1.1.1.1"
        assert (
            await connection.post(vault.ORIGINS["openai"] + CHAT)
        ).status_code == 200


async def test_budget_denies_before_transport(local):
    api, _, budget = local
    await configure(api)
    await policy(api)
    enforcer.get_settings().daily_budget_usd = 0
    assert (await api.post(CHAT, headers=USER, json=BODY)).status_code == 429
    assert budget.spent == budget.requests == 0


@pytest.mark.integration
async def test_provider_rls(isolated_gateway):
    from app.admin.providers import (
        ProviderInput,
        ProviderPatch,
        change,
        remove,
    )
    from app.admin.providers import configure as create

    admin, schema = isolated_gateway
    a, b = uuid4(), uuid4()
    actor = Principal(a, "admin", "admin")
    async with admin.begin() as owner:
        await owner.execute(text(f"SET LOCAL search_path TO {schema}"))
        for tenant in (a, b):
            await owner.execute(
                text("INSERT INTO tenants(id,name,slug) VALUES (:id,'test',:slug)"),
                {"id": tenant, "slug": str(tenant)},
            )
    body = ProviderInput(provider="openai", api_key=SecretStr(SECRET))
    row = await create(actor, body)
    assert (await create(actor, body)).id == row.id
    assert (await vault.credential(a, "openai")).get_secret_value() == SECRET
    async with db.tenant_session(b) as session:
        assert await session.scalar(
            text(
                "SELECT current_user='cordon_app' AND NOT rolbypassrls FROM pg_roles WHERE rolname=current_user"
            )
        )
        assert await session.scalar(
            text(
                "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='tenant_provider_credentials'::regclass"
            )
        )
        assert (
            await session.scalar(
                text("SELECT count(*) FROM tenant_provider_credentials")
            )
            == 0
        )
        assert (
            await session.scalar(
                text("DELETE FROM tenant_provider_credentials RETURNING id")
            )
            is None
        )
    assert not (await change(row.id, actor, ProviderPatch(is_active=False))).is_active
    await remove(row.id, actor)
    meter = Meter(actor, "openai", "gpt-4o-mini", False)
    await meter.finish("deny", "test_policy")
    async with db.tenant_session(a) as session:
        rows = await session.execute(text("SELECT * FROM audit_events ORDER BY seq"))
        assert verify_chain(
            [dict(row) for row in rows.mappings()],
            get_settings().hmac_signing_secret.get_secret_value().encode(),
        )
