from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, JsonValue

Status = Literal["pending", "approved", "rejected", "expired", "consumed"]


class ApprovalError(ValueError):
    """The requested approval cannot authorize this operation."""


class Approval(BaseModel):
    id: UUID
    tenant_id: UUID
    request_id: str
    actor_id: str
    tool_name: str
    payload_sha256: str
    arguments_redacted: dict[str, JsonValue]
    reason: str
    status: Status = "pending"
    reviewed_by: str | None = None
    review_note: str | None = None
    expires_at: AwareDatetime
