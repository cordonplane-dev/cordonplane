from typing import Literal, NamedTuple
from uuid import UUID

from pydantic import BaseModel, computed_field


class BatchKey(NamedTuple):
    tenant: UUID
    model: tuple[str, str] | None
    direction: Literal["input", "output", "approval"]


class RedactionMetadata(BaseModel):
    entity_counts: dict[str, int]
    redacted_field_paths: list[str]

    @computed_field
    def entity_types(self) -> list[str]:
        return sorted(self.entity_counts)
