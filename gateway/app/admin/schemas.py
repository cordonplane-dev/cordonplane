from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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


def _patch_schema(schema: dict[str, Any]) -> None:
    # Omitted fields keep their stored values. Supplied fields follow PolicyInput.
    fields = PolicyInput.model_json_schema()["properties"]
    for field in fields.values():
        field.pop("default", None)
    schema.update(properties=fields, minProperties=1)


class PolicyPatch(StrictModel):
    model_config = ConfigDict(json_schema_extra=_patch_schema)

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
    actor_sub: str | None = None
    actor_type: str | None = None
    actor_role: str | None = None
    tool_name: str
    decision: AuditDecision
    payload_sha256: str
    prev_hash: str
    event_hash: str
    created_at: datetime
    llm_usage: dict[str, Any] | None = None


class AnchorRecord(BaseModel):
    id: UUID
    tenant_id: UUID
    anchored_seq: int
    chain_head_hash: str
    checkpoint_signature: str
    storage_backend: Literal["local_file", "s3_compatible"]
    external_ref: str
    status: Literal["published"]
    created_at: datetime


AnchorStatus = Literal[
    "verified", "not_anchored", "tail_truncated", "mismatch", "sink_unavailable"
]


class Verification(BaseModel):
    status: Literal["valid", "tampered"]
    chain_head_hash: str
    event_count: int
    verified: bool
    anchor_status: AnchorStatus
    tail_truncation_detected: bool
    anchor_mismatch: bool
