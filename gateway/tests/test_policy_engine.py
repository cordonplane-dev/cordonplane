from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from app.policy.engine import evaluate_policies
from app.policy.schemas import EvaluationContext, PolicyRule


@pytest.fixture
def context():
    return EvaluationContext(
        tenant_id=uuid4(),
        actor_id="user",
        actor_role="reader",
        tool_name="read",
        arguments={"file": {"path": "/private/data"}},
        environment="dev",
        estimated_cost_usd=2.5,
    )


def rule(number, expression="true", effect="allow", **options):
    return PolicyRule(
        id=UUID(int=number),
        name=f"rule-{number}",
        cel_expression=expression,
        effect=effect,
        **options,
    )


def test_priority_tie_and_disabled(context):
    rules = [
        rule(1, priority=200),
        rule(3),
        rule(2, 'actor_role == "reader"'),
        rule(4, "bad(", "deny", enabled=False),
    ]
    for ordered in (rules, reversed(rules)):
        decision = evaluate_policies(ordered, context)
        assert decision.effect == "allow"
        assert decision.matched_policy_id == UUID(int=2)
        assert decision.evaluated_count == 3


@pytest.mark.parametrize(
    "expression",
    ['arguments.file.path.startsWith("/private/")', "estimated_cost_usd > 2.0"],
)
def test_deny_overrides_and_short_circuits(context, expression):
    rules = [rule(1), rule(2, expression, "deny"), rule(3, "bad(")]
    decision = evaluate_policies(rules, context)
    assert decision.effect == "deny"
    assert decision.matched_policy_name == "rule-2"
    assert decision.evaluated_count == 2


@pytest.mark.parametrize("rules", [[], [rule(1, "false")], [rule(1, enabled=False)]])
def test_default_deny(context, rules):
    decision = evaluate_policies(rules, context)
    assert decision.effect == "deny"
    assert decision.reason == "default_deny_no_matching_policy"


@pytest.mark.parametrize(
    "expression",
    ['"private-token" + (', "arguments.file.path + 2 > 1", "arguments.missing", "42"],
)
def test_error_after_allow_denies(context, expression):
    decision = evaluate_policies([rule(1), rule(2, expression, "deny")], context)
    assert decision.effect == "deny"
    assert decision.reason.startswith("cel_")
    assert "private" not in decision.model_dump_json()


def test_strict_rule():
    with pytest.raises(ValidationError):
        rule(1, enabled="false")
