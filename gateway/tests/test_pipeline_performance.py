import asyncio
from unittest.mock import patch
from uuid import uuid4

import pytest

from app.pii import redactor
from app.policy.engine import compile_expression, evaluate_policies
from app.policy.schemas import EvaluationContext, PolicyRule


def test_cel_cache_never_reuses_decisions():
    compile_expression.cache_clear()
    ctx = EvaluationContext(
        tenant_id=uuid4(),
        actor_id="a",
        actor_role="reader",
        tool_name="read",
        arguments={},
        environment="test",
        estimated_cost_usd=0.0,
    )
    rule = PolicyRule(
        id=uuid4(),
        name="reader",
        effect="allow",
        cel_expression='actor_role == "reader"',
    )
    assert evaluate_policies([rule], ctx).effect == "allow"
    assert (
        evaluate_policies([rule], ctx.model_copy(update={"actor_role": "other"})).effect
        == "deny"
    )
    info = compile_expression.cache_info()
    assert (info.hits, info.misses, info.maxsize) == (1, 1, 256)
    changed = rule.model_copy(update={"cel_expression": "false"})
    assert evaluate_policies([changed], ctx).effect == "deny"
    assert compile_expression.cache_info().misses == 2
    assert (
        evaluate_policies([rule.model_copy(update={"enabled": False})], ctx).effect
        == "deny"
    )
    assert evaluate_policies([], ctx).effect == "deny"
    invalid = rule.model_copy(update={"cel_expression": "("})
    assert evaluate_policies([invalid], ctx).reason == "cel_compile_error"


@pytest.mark.asyncio
async def test_shared_engines_with_request_local_counts():
    engine = redactor.analyzer("en_core_web_sm")
    shared = redactor._anonymizer
    payload = {"email": "alice@example.com", "nested": ["bob@example.com"]}
    with patch.object(shared, "anonymize", wraps=shared.anonymize) as replace:
        results = await asyncio.gather(
            *(redactor.PresidioPIIRedactor().redact(payload) for _ in range(4))
        )
        assert replace.call_count == 8
    assert redactor.analyzer("en_core_web_sm") is engine
    assert all(
        result
        == (
            {"email": "<EMAIL_ADDRESS_1>", "nested": ["<EMAIL_ADDRESS_2>"]},
            {"EMAIL_ADDRESS": 2},
        )
        for result in results
    )


def test_batch_matches_scalar(monkeypatch):
    sample = {
        "customer": "alice@example.com",
        "contact": ["555-123-4567", "999-12-3456"],
        "password": "private",
        "nested": {"test@example.com": 123},
    }
    inspector = redactor.PresidioPIIRedactor()
    batched = inspector.inspect(sample)
    monkeypatch.setattr(redactor, "field_texts", lambda value: iter(()))
    assert inspector.inspect(sample) == batched
