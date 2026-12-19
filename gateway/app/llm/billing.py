"""Internal prices in microdollars per token. No client-supplied costs."""

import time
from dataclasses import dataclass, field, replace
from typing import Any

from app.audit.writer import AuditDecision, append_audit_event
from app.budget.enforcer import Reservation
from app.core.metrics import outcome
from app.core.telemetry import span
from app.llm.vault import Provider
from app.middleware.auth import Principal

RATES = {
    ("openai", "gpt-4o-mini"): (0.15, 0.60),
    ("openai", "gpt-4o"): (2.50, 10),
    ("anthropic", "claude-3-5-sonnet-20241022"): (3, 15),
}
FALLBACK = (100, 500)


def cost(provider: Provider, model: str, inputs: int, outputs: int) -> int:
    # Prices are in hundredths of a microdollar for exact integer accounting.
    incoming, outgoing = RATES.get((provider, model), FALLBACK)
    return (
        inputs * round(incoming * 100) + outputs * round(outgoing * 100) + 99
    ) // 100


@dataclass
class Meter:
    actor: Principal
    provider: Provider
    model: str
    stream: bool
    started: float = field(default_factory=time.monotonic)
    redactions: dict[str, int] = field(default_factory=dict)
    input_bound: int = 0
    output_bound: int = 0
    inputs: int | None = None
    outputs: int | None = None
    received: int = 0
    final_usage: bool = False
    reservation: Reservation | None = None

    def observe(self, data: dict[str, Any]) -> None:
        usage = (
            data.get("message", {}).get("usage")
            if data.get("type") == "message_start"
            else data.get("usage")
        )
        if not isinstance(usage, dict):
            return
        for name, key in (
            (
                "inputs",
                "prompt_tokens" if self.provider == "openai" else "input_tokens",
            ),
            (
                "outputs",
                "completion_tokens" if self.provider == "openai" else "output_tokens",
            ),
        ):
            value = usage.get(key)
            if type(value) is int and 0 <= value <= 1_000_000_000:
                if name == "inputs" and self.provider == "anthropic":
                    for field_name in (
                        "cache_creation_input_tokens",
                        "cache_read_input_tokens",
                    ):
                        extra = usage.get(field_name, 0)
                        if type(extra) is not int or not 0 <= extra <= 1_000_000_000:
                            raise ValueError("Invalid usage")
                        value += extra
                setattr(self, name, value)
                if name == "outputs" and data.get("type") != "message_start":
                    self.final_usage = True

    async def finish(self, decision: AuditDecision, reason: str) -> None:
        charge = 0
        estimated = self.inputs is None or not self.final_usage
        inputs, outputs = self.inputs, self.outputs
        try:
            if self.reservation:
                hold = self.reservation
                if reason == "rejected":
                    inputs = outputs = 0
                if inputs is None:
                    inputs = self.input_bound
                if outputs is None or (reason != "rejected" and not self.final_usage):
                    outputs = (
                        min(self.output_bound, self.received)
                        if decision == "upstream_error"
                        else self.output_bound
                    )
                charge = cost(self.provider, self.model, inputs, outputs)
                if charge != hold.cost:
                    # REFUND is a signed delta, applied only within the reserved UTC day.
                    await replace(hold, cost=hold.cost - charge).refund()
        except Exception:
            reason = "settlement_unavailable"
            decision = "upstream_error"
            raise
        finally:
            outcome(decision, reason, self.redactions)
            with span("audit_append"):
                await append_audit_event(
                    self.actor.tenant_id,
                    actor_id=self.actor.actor_id,
                    tool_name="llm_invoke",
                    decision=decision,
                    record_usage=True,
                    payload={
                        "provider": self.provider,
                        "model": self.model,
                        "stream": self.stream,
                        "input_tokens": inputs,
                        "output_tokens": outputs,
                        "estimated": estimated,
                        "cost_usd": charge / 1_000_000,
                        "redaction_counts": self.redactions,
                        "latency_ms": int((time.monotonic() - self.started) * 1000),
                        "reason": reason,
                        "decision": decision,
                    },
                )
