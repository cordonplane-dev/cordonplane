import pytest
from evals.offline_gateway import (
    ADMIN,
    INVOKE,
    USER,
    invocation,
    offline_gateway,
    seed_policies,
)


@pytest.mark.asyncio
async def test_full_pipeline():
    async with offline_gateway() as (api, calls, _):
        await seed_policies(api)
        profile = await api.post(
            INVOKE,
            headers=USER,
            json=invocation("get_customer_profile", {"customer_id": "demo"}),
        )
        assert profile.status_code == 200, profile.text
        assert profile.json()["result"] == {
            "customer_id": "demo",
            "email": "<EMAIL_ADDRESS_1>",
            "phone": "<PHONE_NUMBER_1>",
            "ssn": "<US_SSN_1>",
        }
        denied = await api.post(
            INVOKE,
            headers=USER,
            json=invocation(
                "run_readonly_sql", {"query": "SELECT * FROM other_fixture"}
            ),
        )
        assert denied.status_code == 403
        assert denied.json()["policy_decision"]["reason"] == "matched_deny"
        webhook = invocation(
            "send_external_webhook",
            {"url": "https://sink.invalid", "payload": {"email": "alex@example.com"}},
        )
        held = await api.post(INVOKE, headers=USER, json=webhook)
        assert held.status_code == 202, held.text
        assert held.json()["pii_redaction"] == {"EMAIL_ADDRESS": 1}
        identity = held.json()["approval_hold"]["approval_id"]
        assert calls == ["/tools/get_customer_profile"]
        approved = await api.post(f"/v1/admin/hitl/{identity}/approve", headers=ADMIN)
        assert approved.status_code == 200, approved.text
        assert "alex@example.com" not in approved.text
        replay = {**webhook, "hitl_approval_id": identity}
        changed = {
            **replay,
            "arguments": {
                **webhook["arguments"],
                "payload": {"email": "other@example.com"},
            },
        }
        assert (await api.post(INVOKE, headers=USER, json=changed)).status_code == 202
        assert len(calls) == 1
        result = await api.post(INVOKE, headers=USER, json=replay)
        assert result.status_code == 200, result.text
        assert result.json()["result"]["simulated"]
        assert (await api.post(INVOKE, headers=USER, json=replay)).status_code == 202
        assert calls == ["/tools/get_customer_profile", "/tools/send_external_webhook"]
        assert (await api.post("/v1/admin/audit/verify", headers=ADMIN)).json()[
            "status"
        ] == "valid"
