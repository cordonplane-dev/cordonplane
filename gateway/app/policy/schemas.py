from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue

Effect = Literal["allow", "deny"]


class StrictModel(BaseModel):
    model_config = ConfigDict(
        strict=True, extra="forbid", allow_inf_nan=False, frozen=True
    )


class PolicyRule(StrictModel):
    id: UUID
    name: str
    cel_expression: str
    effect: Effect
    priority: int = 100
    enabled: bool = True


class EvaluationContext(StrictModel):
    tenant_id: UUID
    actor_id: str
    actor_role: str
    tool_name: str
    arguments: dict[str, JsonValue]
    environment: str
    estimated_cost_usd: float = Field(ge=0)


class PolicyDecision(StrictModel):
    effect: Effect
    matched_policy_id: UUID | None = None
    matched_policy_name: str | None = None
    reason: str
    evaluated_count: int = Field(ge=0)
