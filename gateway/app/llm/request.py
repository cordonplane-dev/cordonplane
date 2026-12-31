"""Bounded text and tool messages shared by the two HTTP APIs."""

import json
from collections import Counter
from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from app.core.config import get_settings
from app.llm.vault import Provider
from app.pii.redactor import PresidioPIIRedactor
from app.pii.schemas import BatchKey
from app.policy.schemas import EvaluationContext


class Message(BaseModel):
    model_config = ConfigDict(strict=True, extra="allow")
    role: Literal["system", "user", "assistant", "developer", "tool", "function"]
    content: str | list[dict[str, JsonValue]] | None = None

    @model_validator(mode="after")
    def has_content(self) -> "Message":
        if self.content is None and not (self.model_extra or {}).get("tool_calls"):
            raise ValueError("Missing content")
        return self


class Completion(BaseModel):
    model_config = ConfigDict(strict=True, extra="allow", allow_inf_nan=False)
    model: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
    messages: list[Message] = Field(min_length=1, max_length=256)
    max_tokens: int | None = Field(default=None, gt=0)
    max_completion_tokens: int | None = Field(default=None, gt=0)
    stream: bool = False
    stream_options: dict[str, bool] | None = None
    n: Literal[1] = 1

    def parameters(self, provider: Provider) -> tuple[dict[str, Any], int]:
        limit = get_settings().llm_max_tokens
        cap = self.max_tokens or self.max_completion_tokens or limit
        body = self.model_dump(exclude_unset=True)
        if (
            cap > limit
            or ("max_tokens" in body and "max_completion_tokens" in body)
            or (
                provider == "anthropic"
                and (not self.max_tokens or "stream_options" in body)
            )
            or ("max_completion_tokens" in body and self.max_completion_tokens is None)
            or "provider" in body
            or self.model.startswith("sk-")
            or len(json.dumps(body)) > 512_000
        ):
            raise HTTPException(422, "Invalid model parameters")
        body[
            "max_completion_tokens" if self.max_completion_tokens else "max_tokens"
        ] = cap
        if self.stream and provider == "openai":
            options = dict(self.stream_options or {})
            options.setdefault("include_usage", True)
            body["stream_options"] = options
        return body, cap


class LLMContext(EvaluationContext):
    action_type: Literal["llm_invoke"] = "llm_invoke"
    provider: Provider
    model: str
    stream: bool
    estimated_tokens: int
    redaction_counts: dict[str, int]


async def sanitize(
    body: dict[str, Any], redactor: PresidioPIIRedactor, batch_key: BatchKey
) -> dict[str, int]:
    counts: Counter[str] = Counter()

    async def clean(value: Any) -> Any:
        result, seen = await redactor.redact(value, batch_key=batch_key)
        counts.update(seen)
        return result

    async def content(value: Any) -> Any:
        if isinstance(value, str):
            return await clean(value)
        if isinstance(value, list):
            for part in value:
                if not isinstance(part, dict):
                    raise TypeError("Invalid block")
                for field in ("text", "refusal", "input", "thinking"):
                    if field in part:
                        part[field] = await clean(part[field])
                if "content" in part:
                    part["content"] = await content(part["content"])
                if part.get("type") not in {
                    "text",
                    "input_text",
                    "output_text",
                    "tool_use",
                    "tool_result",
                    "refusal",
                    "thinking",
                }:
                    raise ValueError("Unsupported content block")
        elif value is not None:
            raise ValueError("Invalid content")
        return value

    try:
        if "system" in body:
            body["system"] = await content(body["system"])
        for message in body["messages"]:
            if "content" in message:
                message["content"] = await content(message["content"])
            calls = [call["function"] for call in message.get("tool_calls", [])]
            if "function_call" in message:
                calls.append(message["function_call"])
            for function in calls:
                function["arguments"] = json.dumps(
                    await clean(json.loads(function["arguments"])),
                    separators=(",", ":"),
                )
            for field in ("refusal", "reasoning_content"):
                if field in message:
                    message[field] = await clean(message[field])
    except (ValueError, TypeError, KeyError):
        raise HTTPException(422, "Invalid message content") from None
    return dict(counts)
