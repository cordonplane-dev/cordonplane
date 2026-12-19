import pytest
from evals.offline_gateway import (
    ADMIN,
    INVOKE,
    USER,
    invocation,
    offline_gateway,
    seed_policies,
)
from sqlalchemy import text

pytestmark = pytest.mark.asyncio
POLICIES = "/v1/admin/policies"
HITL = "/v1/admin/hitl"


async def test_admin_guard():
    async with offline_gateway() as (api, _, _):
        for path in (POLICIES, HITL, "/v1/admin/audit"):
            assert (await api.get(path, headers=USER)).status_code == 403
            assert (await api.get(path)).status_code == 401
        assert (
            await api.post("/v1/admin/audit/verify", headers=USER)
        ).status_code == 403
        for origin, allowed in [
            ("http://localhost:3000", True),
            ("https://other.invalid", False),
        ]:
            result = await api.options(
                POLICIES,
                headers={"Origin": origin, "Access-Control-Request-Method": "PATCH"},
            )
            assert ("access-control-allow-origin" in result.headers) == allowed


async def test_policy_crud():
    async with offline_gateway() as (api, _, _):
        policy = {"name": "reader", "cel_expression": "true", "effect": "allow"}
        invalid = {**policy, "cel_expression": "bad("}
        assert (await api.post(POLICIES, headers=USER, json=policy)).status_code == 403
        assert (
            await api.post(POLICIES, headers=ADMIN, json=invalid)
        ).status_code == 422
        created = await api.post(POLICIES, headers=ADMIN, json=policy)
        assert created.status_code == 201, created.text
        path = POLICIES + "/" + created.json()["id"]
        assert (await api.patch(path, headers=ADMIN, json=invalid)).status_code == 422
        changed = await api.patch(path, headers=ADMIN, json={"enabled": False})
        assert changed.status_code == 200
        assert (await api.get(POLICIES, headers=ADMIN)).json() == [changed.json()]
        assert changed.json()["enabled"] is False
        assert (await api.delete(path, headers=ADMIN)).status_code == 204
        assert (await api.get(POLICIES, headers=ADMIN)).json() == []


async def test_reject_and_verify():
    async with offline_gateway() as (api, calls, engine):
        await seed_policies(api)
        body = invocation("get_customer_profile", {"customer_id": "demo"}, 20)
        hold = await api.post(INVOKE, json=body, headers=USER)
        assert hold.status_code == 202, hold.text
        identity = hold.json()["approval_hold"]["approval_id"]
        pending = await api.get(HITL, params={"status": "pending"}, headers=ADMIN)
        assert pending.json()[0]["id"] == identity
        path = f"{HITL}/{identity}"
        assert (await api.post(path + "/reject", headers=USER)).status_code == 403
        rejected = await api.post(
            path + "/reject", headers=ADMIN, json={"review_note": "over limit"}
        )
        assert rejected.status_code == 200, rejected.text
        assert rejected.json()["status"] == "rejected"
        assert (await api.post(path + "/approve", headers=ADMIN)).status_code == 409
        assert not calls
        events = (await api.get("/v1/admin/audit?limit=1", headers=ADMIN)).json()
        assert len(events) == 1 and events[0]["decision"] == "hitl_reject"
        verify = "/v1/admin/audit/verify"
        status = (await api.post(verify, headers=ADMIN)).json()
        assert status == {
            "verified": True,
            "anchor_status": "not_anchored",
            "tail_truncation_detected": False,
            "anchor_mismatch": False,
            "status": "valid",
            "event_count": 2,
            "chain_head_hash": events[0]["event_hash"],
        }
        with engine.begin() as conn:
            conn.execute(text("UPDATE audit_events SET decision='allow' WHERE seq=1"))
        assert (await api.post(verify, headers=ADMIN)).json()["status"] == "tampered"
