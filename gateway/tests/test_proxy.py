from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from redis.exceptions import ConnectionError as RedisConnectionError

from app.budget import enforcer
from app.main import app
from app.middleware import auth
from app.policy.schemas import PolicyRule
from app.proxy import client, router
from app.proxy.hooks import ApprovalHold, NoApproval, NoRedaction

PATH = "/v1/mcp/invoke"
HEADERS = {"Authorization": "Bearer test-key"}


@pytest.fixture
def proxy(monkeypatch):
    tenant = uuid4()
    settings = SimpleNamespace(
        hmac_signing_secret=SecretStr("test-only"),
        requests_per_minute=2,
        daily_budget_usd=1,
        mcp_upstream="http://127.0.0.1:8000",
        mcp_allowlist=("http://127.0.0.1:8000",),
    )
    for module in (auth, client, enforcer):
        monkeypatch.setattr(module, "get_settings", lambda: settings)
    principal = auth.Principal(tenant, "actor", "reader")
    lookup = AsyncMock(return_value=(auth.key_digest("test-key"), principal))
    monkeypatch.setattr(auth, "lookup", lookup)
    rule = PolicyRule(id=uuid4(), name="read", effect="allow", cel_expression="true")
    policies = AsyncMock(return_value=[rule])
    audit = AsyncMock(return_value={"id": uuid4()})
    upstream = AsyncMock(return_value={"customer_id": "demo"})
    cache = AsyncMock()
    cache.__aenter__.return_value = cache
    cache.eval.return_value = [1, 123]
    monkeypatch.setattr(enforcer, "budget_key", lambda tenant: f"test:{tenant}")
    monkeypatch.setattr(enforcer, "redis_client", lambda: cache)
    monkeypatch.setattr(router, "fetch_enabled_policies", policies)
    monkeypatch.setattr(router, "append_audit_event", audit)
    monkeypatch.setattr(client, "invoke", upstream)
    body = {
        "tenant_id": str(tenant),
        "actor_id": "actor",
        "actor_role": "reader",
        "tool_name": "get_customer_profile",
        "environment": "test",
        "arguments": {"customer_id": "demo"},
        "estimated_cost_usd": 0.25,
    }
    app.dependency_overrides[router.get_gate] = NoApproval
    app.dependency_overrides[router.get_redactor] = NoRedaction
    with TestClient(app) as api:
        yield SimpleNamespace(
            api=api,
            body=body,
            lookup=lookup,
            settings=settings,
            policies=policies,
            audit=audit,
            upstream=upstream,
            cache=cache,
        )
    app.dependency_overrides.clear()


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Basic bad"},
        {"X-API-Key": "wrong"},
        {**HEADERS, "X-API-Key": "test-key"},
    ],
)
def test_unauthorized(proxy, headers):
    response = proxy.api.post(PATH, json=proxy.body, headers=headers)
    assert response.status_code == 401
    assert UUID(response.headers["X-Request-ID"])
    proxy.upstream.assert_not_called()


def test_revoked(proxy):
    proxy.lookup.return_value = None
    assert proxy.api.post(PATH, json=proxy.body, headers=HEADERS).status_code == 401
    proxy.policies.assert_not_called()


@pytest.mark.parametrize("field", ["tenant_id", "actor_id", "actor_role"])
def test_spoof(proxy, field):
    proxy.body[field] = str(uuid4())
    response = proxy.api.post(PATH, json=proxy.body, headers=HEADERS)
    assert response.status_code == 403
    assert response.json()["policy_decision"]["reason"] == "identity_mismatch"
    assert str(proxy.audit.await_args.args[0]) != proxy.body[field]
    proxy.policies.assert_not_called()
    proxy.upstream.assert_not_called()


def test_contract_validation(proxy):
    for invalid in (
        {"unexpected": 1},
        {"estimated_cost_usd": -1},
        {"tenant_id": "wrong"},
    ):
        response = proxy.api.post(PATH, json={**proxy.body, **invalid}, headers=HEADERS)
        assert response.status_code == 422
    proxy.upstream.assert_not_called()


@pytest.mark.parametrize(
    "reason",
    [
        "default_deny_no_matching_policy",
        "budget_exceeded",
        "rate_limit_exceeded",
        "budget_unavailable",
        "upstream_disallowed",
    ],
)
def test_denied(proxy, reason):
    if reason == "default_deny_no_matching_policy":
        proxy.policies.return_value = []
    elif reason == "budget_unavailable":
        proxy.cache.eval.side_effect = RedisConnectionError("private")
    elif reason == "upstream_disallowed":
        proxy.settings.mcp_upstream = "http://example.invalid"
    else:
        proxy.cache.eval.return_value = [
            -1 if reason == "rate_limit_exceeded" else -2,
            123,
        ]
    response = proxy.api.post(PATH, json=proxy.body, headers=HEADERS)
    assert response.status_code == 403
    assert set(response.json()) == {
        "audit_event_id",
        "policy_decision",
        "pii_redaction",
    }
    assert response.json()["policy_decision"]["reason"] == reason
    assert proxy.audit.await_args.kwargs["decision"] == "deny"
    if reason == "default_deny_no_matching_policy":
        proxy.cache.eval.assert_not_called()
    proxy.upstream.assert_not_called()


def test_tool_path_rejected(proxy):
    proxy.body["tool_name"] = "../other"
    assert proxy.api.post(PATH, json=proxy.body, headers=HEADERS).status_code == 403
    proxy.upstream.assert_not_called()


def test_allowed(proxy):
    response = proxy.api.post(PATH, json=proxy.body, headers={"X-API-Key": "test-key"})
    assert response.status_code == 200
    assert UUID(response.headers["X-Request-ID"])
    assert response.json()["result"] == {"customer_id": "demo"}
    assert response.json()["pii_redaction"] == {}
    assert response.json()["policy_decision"]["effect"] == "allow"
    assert response.json()["audit_event_id"] == str(proxy.audit.return_value["id"])
    proxy.upstream.assert_awaited_once_with(
        "http://127.0.0.1:8000/tools/get_customer_profile", proxy.body["arguments"]
    )


def test_hold(proxy):
    hold = ApprovalHold(
        approval_id=uuid4(), expires_at=datetime.now(UTC), reason="review"
    )
    gate = AsyncMock()
    gate.check.return_value = hold
    app.dependency_overrides[router.get_gate] = lambda: gate
    response = proxy.api.post(PATH, json=proxy.body, headers=HEADERS)
    assert response.status_code == 202
    assert response.json()["approval_hold"]["status"] == "pending"
    proxy.upstream.assert_not_called()
    proxy.cache.eval.assert_not_called()


def test_redaction(proxy):
    hook = AsyncMock()
    hook.redact.side_effect = [
        ({"customer_id": "masked"}, {"ID": 1}),
        ("screened", {"ID": 2}),
    ]
    app.dependency_overrides[router.get_redactor] = lambda: hook
    response = proxy.api.post(PATH, json=proxy.body, headers=HEADERS)
    assert response.json()["result"] == "screened"
    assert response.json()["pii_redaction"] == {"ID": 3}
    assert proxy.upstream.await_args.args[1] == {"customer_id": "masked"}


def test_connect_failure_refunds(proxy):
    proxy.upstream.side_effect = httpx.ConnectError("private")
    response = proxy.api.post(PATH, json=proxy.body, headers=HEADERS)
    assert response.status_code == 403
    assert proxy.audit.await_args.kwargs["decision"] == "upstream_error"
    assert proxy.cache.eval.await_args.args[0] == enforcer.REFUND
    assert "private" not in response.text


def test_real_approval_hook(proxy, monkeypatch):
    from app.hitl import repository

    saved = AsyncMock()
    monkeypatch.setattr(repository, "create", saved)
    proxy.settings.hitl_threshold_usd = 10
    proxy.settings.hitl_ttl_minutes = 15
    proxy.settings.pii_spacy_model = "en_core_web_sm"
    monkeypatch.setattr(router, "get_settings", lambda: proxy.settings)
    app.dependency_overrides.clear()
    body = {
        **proxy.body,
        "tool_name": "send_external_webhook",
        "arguments": {"payload": {"contact": "alex@example.com"}},
    }
    invalid = proxy.api.post(
        PATH, json=body, headers={**HEADERS, "X-Approval-ID": "invalid"}
    )
    assert invalid.status_code == 422
    response = proxy.api.post(PATH, json=body, headers=HEADERS)
    assert response.status_code == 202
    approval = saved.await_args.args[0]
    assert approval.request_id == response.headers["X-Request-ID"]
    assert response.json()["approval_hold"]["approval_id"] == str(approval.id)
    assert approval.arguments_redacted["payload"]["contact"] == "<EMAIL_ADDRESS_1>"
    assert "alex@example.com" not in response.text
    proxy.upstream.assert_not_called()
    proxy.cache.eval.assert_not_called()
