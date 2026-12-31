from collections import Counter
from datetime import timedelta
from typing import Annotated
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, JsonValue, field_validator

from app.audit.writer import AuditDecision, append_audit_event
from app.budget.enforcer import reserve
from app.core.config import get_settings
from app.core.metrics import outcome as record_outcome
from app.core.telemetry import span
from app.hitl.schemas import ApprovalError
from app.hitl.service import HITLGateService
from app.middleware.auth import Principal
from app.pii.redactor import PresidioPIIRedactor
from app.pii.schemas import BatchKey
from app.policy.engine import evaluate_policies
from app.policy.repository import fetch_enabled_policies
from app.policy.schemas import EvaluationContext, PolicyDecision
from app.proxy import client
from app.proxy.hooks import (
    ApprovalHold,
    HITLGateProtocol,
    PIIRedactorProtocol,
)

router = APIRouter()


# Inline cheap dependency factories instead of scheduling two worker trips.
async def get_redactor() -> PresidioPIIRedactor:
    settings = get_settings()
    return PresidioPIIRedactor(
        settings.pii_spacy_model,
        batching=getattr(settings, "pii_batching_enabled", False),
    )


class InvokeRequest(EvaluationContext):
    hitl_approval_id: UUID | None = Field(default=None, strict=False)

    @field_validator("tenant_id", mode="before")
    @classmethod
    def parse_uuid(cls, value: object) -> UUID:
        if isinstance(value, str):
            return UUID(value)
        raise ValueError("Expected UUID string")


async def get_gate(
    body: InvokeRequest,
    request: Request,
    redactor: Annotated[PIIRedactorProtocol, Depends(get_redactor)],
    x_approval_id: Annotated[UUID | None, Header()] = None,
) -> HITLGateService:
    if (
        body.hitl_approval_id
        and x_approval_id
        and body.hitl_approval_id != x_approval_id
    ):
        from fastapi import HTTPException

        raise HTTPException(422, "Conflicting approval IDs")
    settings = get_settings()
    return HITLGateService(
        threshold_usd=settings.hitl_threshold_usd,
        ttl=timedelta(minutes=settings.hitl_ttl_minutes),
        request_id=request.state.request_id,
        replay_id=body.hitl_approval_id or x_approval_id,
        redactor=redactor,
    )


class DeniedResponse(BaseModel, extra="forbid"):
    audit_event_id: UUID
    policy_decision: PolicyDecision
    pii_redaction: dict[str, Annotated[int, Field(gt=0)]]


class InvokeResponse(DeniedResponse):
    result: JsonValue


class ApprovalHoldResponse(DeniedResponse):
    approval_hold: ApprovalHold


@router.post(
    "/v1/mcp/invoke",
    operation_id="invokeTool",
    response_model=InvokeResponse,
    responses={202: {"model": ApprovalHoldResponse}, 403: {"model": DeniedResponse}},
)
async def invoke_tool(
    body: InvokeRequest,
    request: Request,
    redactor: Annotated[PIIRedactorProtocol, Depends(get_redactor)],
    gate: Annotated[HITLGateProtocol, Depends(get_gate)],
) -> InvokeResponse | JSONResponse:
    principal: Principal = request.state.principal
    context = EvaluationContext.model_validate(
        body.model_dump(exclude={"hitl_approval_id"})
    )
    counts: Counter[str] = Counter()
    arguments: JsonValue = {}
    if (body.tenant_id, body.actor_id, body.actor_role) != (
        principal.tenant_id,
        principal.actor_id,
        principal.actor_role,
    ):
        policy = PolicyDecision(
            effect="deny", reason="identity_mismatch", evaluated_count=0
        )
    else:
        with span("pii_redact"):
            arguments, input_counts = await redactor.redact(
                context.arguments,
                batch_key=BatchKey(principal.tenant_id, None, "input"),
            )
        counts.update(input_counts)
        with span("policy_eval"):
            rules = await fetch_enabled_policies(principal.tenant_id)
            policy = evaluate_policies(
                rules, context.model_copy(update={"arguments": arguments})
            )

    async def audit(outcome: AuditDecision, reason: str) -> UUID:
        record_outcome(outcome, reason, counts)
        with span("audit_append"):
            event = await append_audit_event(
                principal.tenant_id,
                actor_id=principal.actor_id,
                tool_name=body.tool_name,
                decision=outcome,
                payload={
                    "request_id": request.state.request_id,
                    "pii_redaction": dict(counts),
                    "estimated_cost_usd": context.estimated_cost_usd,
                    "policy": policy.model_dump(),
                    "reason": reason,
                },
            )
        return UUID(str(event["id"]))

    async def deny(reason: str) -> JSONResponse:
        decision = (
            policy
            if policy.effect == "deny"
            else PolicyDecision(
                effect="deny", reason=reason, evaluated_count=policy.evaluated_count
            )
        )
        denied = DeniedResponse(
            audit_event_id=await audit(
                "upstream_error" if reason == "upstream_error" else "deny", reason
            ),
            policy_decision=decision,
            pii_redaction=dict(counts),
        )
        return JSONResponse(denied.model_dump(mode="json"), status_code=403)

    if policy.effect == "deny":
        return await deny(policy.reason)
    try:
        url = client.tool_url(body.tool_name)
    except ValueError:
        return await deny("upstream_disallowed")
    if not isinstance(arguments, dict):
        return await deny("invalid_arguments")
    try:
        with span("hitl_gate"):
            hold = await gate.check(context, policy)
    except ApprovalError:
        # A failed replay can only initiate a fresh review, never authorize execution.
        if not isinstance(gate, HITLGateService) or gate.replay_id is None:
            return await deny("invalid_approval")
        gate.replay_id = None
        with span("hitl_gate"):
            hold = await gate.check(context, policy)
        if hold is None:
            return await deny("invalid_approval")
    if hold is not None:
        pending = ApprovalHoldResponse(
            audit_event_id=await audit("hitl_hold", "pending_approval"),
            policy_decision=policy,
            pii_redaction=dict(counts),
            approval_hold=hold,
        )
        return JSONResponse(pending.model_dump(mode="json"), status_code=202)
    with span("budget_reserve"):
        reservation = await reserve(body.tenant_id, body.estimated_cost_usd)
    if isinstance(reservation, str):
        return await deny(reservation)
    try:
        output = await client.invoke(url, arguments)
    except (httpx.HTTPError, ValueError) as error:
        # A read timeout may follow successful execution. Refund only known non-execution.
        denial = await deny("upstream_error")
        if isinstance(error, (httpx.ConnectError, httpx.ConnectTimeout)) or (
            isinstance(error, httpx.HTTPStatusError)
            and error.response.status_code == 422
        ):
            await reservation.refund()
        return denial
    with span("pii_redact"):
        result, output_counts = await redactor.redact(
            output, batch_key=BatchKey(principal.tenant_id, None, "output")
        )
    counts.update(output_counts)
    return InvokeResponse(
        audit_event_id=await audit("allow", policy.reason),
        policy_decision=policy,
        pii_redaction=dict(counts),
        result=result,
    )
