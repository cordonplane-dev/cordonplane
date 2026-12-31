import json
from typing import Any

import anyio
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import SecretStr

from app.budget.enforcer import reserve
from app.core.config import get_settings
from app.core.telemetry import span, upstream_wait
from app.llm import upstream
from app.llm.billing import Meter, cost
from app.llm.request import Completion, LLMContext, sanitize
from app.llm.vault import ORIGINS, Provider, credential
from app.middleware.auth import Principal
from app.pii.schemas import BatchKey
from app.policy.engine import evaluate_policies
from app.policy.repository import fetch_enabled_policies
from app.proxy.router import get_redactor

router = APIRouter(
    tags=["LLM"],
    responses={
        403: {"description": "Policy denied the request"},
        404: {"description": "Provider not configured"},
        429: {"description": "Budget limit reached"},
        502: {"description": "Provider unavailable"},
    },
)


@router.post("/v1/chat/completions")
async def chat(request: Request, body: Completion) -> Response:
    return await invoke("openai", request.state.principal, body)


@router.post("/v1/messages")
async def messages(request: Request, body: Completion) -> Response:
    return await invoke("anthropic", request.state.principal, body)


async def invoke(provider: Provider, actor: Principal, body: Completion) -> Response:
    params, cap = body.parameters(provider)
    meter = Meter(actor, provider, body.model, body.stream)
    try:
        key = await credential(actor.tenant_id, provider)
        with span("pii_redact"):
            meter.redactions = await sanitize(
                params,
                await get_redactor(),
                BatchKey(actor.tenant_id, (provider, body.model), "input"),
            )
        # UTF-8 bytes bound text token count; include message framing overhead.
        meter.input_bound = (
            len(json.dumps(params, ensure_ascii=False).encode())
            + 32 * len(body.messages)
            + 256
        )
        meter.output_bound = cap
        maximum = cost(provider, body.model, meter.input_bound, cap) / 1_000_000
        context = LLMContext(
            tenant_id=actor.tenant_id,
            actor_id=actor.actor_id,
            actor_role=actor.actor_role,
            tool_name="llm_invoke",
            arguments=params,
            environment=get_settings().app_env,
            estimated_cost_usd=maximum,
            provider=provider,
            model=body.model,
            stream=body.stream,
            estimated_tokens=meter.input_bound + cap,
            redaction_counts=meter.redactions,
        )
        with span("policy_eval"):
            decision = evaluate_policies(
                await fetch_enabled_policies(actor.tenant_id), context
            )
        if decision.effect != "allow":
            raise HTTPException(403, decision.reason)
        with span("budget_reserve"):
            hold = await reserve(actor.tenant_id, maximum)
        if isinstance(hold, str):
            raise HTTPException(503 if hold == "budget_unavailable" else 429, hold)
        meter.reservation = hold
    except HTTPException as exc:
        await meter.finish("deny", str(exc.detail))
        raise
    except Exception:  # noqa: BLE001 - redact database and encryption errors.
        await meter.finish("deny", "dependency_unavailable")
        raise HTTPException(503, "Gateway unavailable") from None
    return await forward(meter, key, params)


async def forward(meter: Meter, key: SecretStr, params: dict[str, Any]) -> Response:
    connection = None
    response = None
    reason = "interrupted"
    try:
        connection = upstream.client()
        if meter.provider == "openai":
            path = "/v1/chat/completions"
            headers = {"Authorization": "Bearer " + key.get_secret_value()}
        else:
            path = "/v1/messages"
            headers = {
                "x-api-key": key.get_secret_value(),
                "anthropic-version": "2023-06-01",
            }
        outbound = connection.build_request(
            "POST", ORIGINS[meter.provider] + path, json=params, headers=headers
        )
        try:
            with upstream_wait():
                response = await connection.send(outbound, stream=True)
        finally:
            outbound.headers.pop("authorization", None)
            outbound.headers.pop("x-api-key", None)
        if response.status_code != 200:
            reason = "rejected"
            raise ValueError
        if meter.stream:
            if (
                response.headers.get("content-type", "").split(";")[0].strip()
                != "text/event-stream"
            ):
                raise ValueError
            relay = upstream.Relay(response, connection, meter, key)
            reason = "streaming"
            return relay
        with upstream_wait():
            raw = await response.aread()
        meter.received = len(raw)
        data = json.loads(raw)
        if (
            not isinstance(data, dict)
            or "error" in data
            or key.get_secret_value() in json.dumps(data)
        ):
            raise ValueError
        meter.observe(data)
        result = JSONResponse(data)
        reason = "completed"
        return result
    except Exception:  # noqa: BLE001 - provider errors may contain key material.
        raise HTTPException(502, "Provider unavailable") from None
    finally:
        if reason != "streaming":
            with anyio.CancelScope(shield=True):
                try:
                    if response is not None:
                        await response.aclose()
                finally:
                    try:
                        if connection is not None:
                            await connection.aclose()
                    finally:
                        await meter.finish(
                            "allow" if reason == "completed" else "upstream_error",
                            reason,
                        )
