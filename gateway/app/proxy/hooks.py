from typing import Literal, Protocol
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, JsonValue

from app.pii.schemas import BatchKey
from app.policy.schemas import EvaluationContext, PolicyDecision


class ApprovalHold(BaseModel, extra="forbid"):
    approval_id: UUID
    status: Literal["pending"] = "pending"
    expires_at: AwareDatetime
    reason: str


class PIIRedactorProtocol(Protocol):
    async def redact(
        self, value: JsonValue, *, batch_key: BatchKey | None = None
    ) -> tuple[JsonValue, dict[str, int]]: ...


class HITLGateProtocol(Protocol):
    async def check(
        self, context: EvaluationContext, decision: PolicyDecision
    ) -> ApprovalHold | None: ...


class NoRedaction:
    async def redact(
        self, value: JsonValue, *, batch_key: BatchKey | None = None
    ) -> tuple[JsonValue, dict[str, int]]:
        return value, {}


class NoApproval:
    async def check(
        self, context: EvaluationContext, decision: PolicyDecision
    ) -> ApprovalHold | None:
        return None
