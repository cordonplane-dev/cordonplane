from collections.abc import Iterable
from functools import lru_cache
from typing import Any

from cel_expr_python import cel  # type: ignore[import-untyped]

from app.policy.schemas import EvaluationContext, PolicyDecision, PolicyRule

_ENV = cel.NewEnv(
    variables={
        "tenant_id": cel.Type.STRING,
        "actor_id": cel.Type.STRING,
        "actor_role": cel.Type.STRING,
        "tool_name": cel.Type.STRING,
        "action_type": cel.Type.STRING,
        "provider": cel.Type.STRING,
        "model": cel.Type.STRING,
        "stream": cel.Type.BOOL,
        "estimated_tokens": cel.Type.INT,
        "redaction_counts": cel.Type.Map(cel.Type.STRING, cel.Type.INT),
        "arguments": cel.Type.Map(cel.Type.STRING, cel.Type.DYN),
        "environment": cel.Type.STRING,
        "estimated_cost_usd": cel.Type.DOUBLE,
    }
)


@lru_cache(maxsize=256)
def compile_expression(source: str) -> Any:
    # Exact source is the cache key. Never cache a tenant's rules or a decision.
    return _ENV.compile(source)


def validate_expression(source: str) -> None:
    try:
        result_type = compile_expression(source).return_type()
    except Exception as exc:
        raise ValueError("Invalid CEL expression") from exc
    if result_type not in (cel.Type.BOOL, cel.Type.DYN):
        raise ValueError("Expected a Boolean CEL expression")


def evaluate_policies(
    rules: Iterable[PolicyRule], context: EvaluationContext
) -> PolicyDecision:
    ordered = sorted(
        (rule for rule in rules if rule.enabled),
        key=lambda rule: (rule.priority, rule.id),
    )
    data = {
        "action_type": "mcp_invoke",
        "provider": "",
        "model": "",
        "stream": False,
        "estimated_tokens": 0,
        "redaction_counts": {},
    }
    data.update(context.model_dump(mode="json"))
    match = None
    count = 0
    for count, rule in enumerate(ordered, 1):
        try:
            expression = compile_expression(rule.cel_expression)
        except Exception:  # noqa: BLE001 - Fail closed for all native CEL errors.
            return PolicyDecision(
                effect="deny", reason="cel_compile_error", evaluated_count=count
            )
        try:
            result = expression.eval(data=data)
            if result.type() != cel.Type.BOOL:
                return PolicyDecision(
                    effect="deny",
                    reason="cel_non_boolean_or_runtime_error",
                    evaluated_count=count,
                )
            matched = result.plain_value()
        except Exception:  # noqa: BLE001 - Fail closed for all native CEL errors.
            return PolicyDecision(
                effect="deny", reason="cel_runtime_error", evaluated_count=count
            )
        if matched is True:
            if rule.effect == "deny":
                match = rule
                break
            if match is None:
                match = rule
    if match is None:
        return PolicyDecision(
            effect="deny",
            reason="default_deny_no_matching_policy",
            evaluated_count=count,
        )
    return PolicyDecision(
        effect=match.effect,
        matched_policy_id=match.id,
        matched_policy_name=match.name,
        reason="matched_" + match.effect,
        evaluated_count=count,
    )
