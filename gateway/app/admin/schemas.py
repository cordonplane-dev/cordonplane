from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator

from app.audit.writer import AuditDecision
from app.policy.engine import validate_expression
from app.policy.schemas import Effect, StrictModel


class PolicyInput(StrictModel):
    name: str = Field(min_length=1)
    cel_expression: str
    effect: Effect
    priority: int = Field(default=100, ge=-2147483648, le=2147483647)
    enabled: bool = True

    @field_validator("cel_expression")
    @classmethod
    def valid_cel(cls, value: str) -> str:
        validate_expression(value)
        return value


class PolicyPatch(StrictModel):
    name: str | None = None
    cel_expression: str | None = None
    effect: Effect | None = None
    priority: int | None = None
    enabled: bool | None = None

    @model_validator(mode="after")
    def non_empty(self) -> "PolicyPatch":
        if (
            not self.model_fields_set
            or None in self.model_dump(exclude_unset=True).values()
        ):
            raise ValueError("Provide at least one non-null policy field")
        return self


class Review(StrictModel):
    review_note: str | None = None


class AuditEvent(BaseModel):
    id: UUID
    tenant_id: UUID
    seq: int
    actor_id: str
    tool_name: str
    decision: AuditDecision
    payload_sha256: str
    prev_hash: str
    event_hash: str
    created_at: datetime


class Verification(BaseModel):
    status: Literal["valid", "tampered"]
    chain_head_hash: str
    event_count: int
