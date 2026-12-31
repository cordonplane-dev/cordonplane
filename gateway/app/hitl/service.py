import hmac
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from app.audit.hash_chain import payload_sha256
from app.core.metrics import hitl
from app.hitl import repository
from app.hitl.schemas import Approval, ApprovalError, Status
from app.pii.redactor import PresidioPIIRedactor
from app.pii.schemas import BatchKey
from app.policy.schemas import EvaluationContext, PolicyDecision
from app.proxy.hooks import ApprovalHold, PIIRedactorProtocol


class HITLGateService:
    def __init__(
        self,
        *,
        threshold_usd: float = 10,
        ttl: timedelta = timedelta(minutes=15),
        request_id: str | None = None,
        replay_id: UUID | None = None,
        redactor: PIIRedactorProtocol | None = None,
    ):
        self.threshold_usd = threshold_usd
        self.ttl = ttl
        self.request_id = request_id
        self.replay_id = replay_id
        self.redactor = redactor or PresidioPIIRedactor()

    async def check(
        self, context: EvaluationContext, decision: PolicyDecision
    ) -> ApprovalHold | None:
        if decision.effect != "allow":
            raise ApprovalError("Policy denied")
        if self.replay_id is not None:
            await self.consume(context, self.replay_id)
            return None
        if context.tool_name == "send_external_webhook":
            reason = "external_webhook"
        elif context.estimated_cost_usd > self.threshold_usd:
            reason = "high_estimated_cost"
        else:
            return None
        digest = payload_sha256(context.model_dump())
        clean, _ = await self.redactor.redact(
            context.arguments, batch_key=BatchKey(context.tenant_id, None, "approval")
        )
        if not isinstance(clean, dict):
            raise ApprovalError("Invalid redacted arguments")
        approval = Approval(
            id=uuid4(),
            tenant_id=context.tenant_id,
            request_id=self.request_id or str(uuid4()),
            actor_id=context.actor_id,
            tool_name=context.tool_name,
            reason=reason,
            payload_sha256=digest,
            arguments_redacted=clean,
            expires_at=datetime.now(UTC) + self.ttl,
        )
        await repository.create(approval)
        hitl("pending")
        return ApprovalHold(
            approval_id=approval.id, reason=reason, expires_at=approval.expires_at
        )

    async def _transition(
        self,
        tenant_id: UUID,
        approval_id: UUID,
        target: Status,
        reviewer: str | None = None,
        note: str | None = None,
        digest: str | None = None,
    ) -> Approval:
        async with repository.locked(tenant_id, approval_id) as (approval, now):
            if (
                approval.status in {"pending", "approved"}
                and now >= approval.expires_at
            ):
                approval.status = "expired"
            elif target == "consumed":
                if (
                    approval.status != "approved"
                    or not digest
                    or not hmac.compare_digest(approval.payload_sha256, digest)
                ):
                    raise ApprovalError("Approval does not authorize this request")
                approval.status = "consumed"
            elif (
                target in {"approved", "rejected"}
                and approval.status == "pending"
                and reviewer
                and reviewer.strip()
            ):
                approval.status = target
                approval.reviewed_by = reviewer
                approval.review_note = note
            else:
                raise ApprovalError("Invalid approval transition")
        hitl(approval.status)
        # Commit expiry before rejecting a late decision.
        if approval.status != target:
            raise ApprovalError("Approval expired")
        return approval

    async def approve(
        self,
        tenant_id: UUID,
        approval_id: UUID,
        reviewed_by: str,
        review_note: str | None = None,
    ) -> Approval:
        return await self._transition(
            tenant_id, approval_id, "approved", reviewed_by, review_note
        )

    async def reject(
        self,
        tenant_id: UUID,
        approval_id: UUID,
        reviewed_by: str,
        review_note: str | None = None,
    ) -> Approval:
        return await self._transition(
            tenant_id, approval_id, "rejected", reviewed_by, review_note
        )

    async def expire(self, tenant_id: UUID, approval_id: UUID) -> Approval:
        return await self._transition(tenant_id, approval_id, "expired")

    async def consume(self, context: EvaluationContext, approval_id: UUID) -> Approval:
        return await self._transition(
            context.tenant_id,
            approval_id,
            "consumed",
            digest=payload_sha256(context.model_dump()),
        )
