"""Exercise an existing synthetic reader and correlate its two audit events."""

import os
import re
from uuid import UUID

from .common import admin, expect, require, run, secret

TOOL = "get_customer_profile"
MASKS = {"email": "EMAIL_ADDRESS", "phone": "PHONE_NUMBER", "ssn": "US_SSN"}


def rule(actor):
    require(
        re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", actor), "Invalid CORDON_READER_ACTOR."
    )
    return (
        'action_type == "mcp_invoke" && actor_role == "reader" && '
        f'actor_id == "{actor}" && environment == "test" && '
        'tool_name == "get_customer_profile" && size(arguments) == 1 && '
        'has(arguments.customer_id) && arguments.customer_id == "demo-001"'
    )


def check(client):
    actor = os.environ.get("CORDON_READER_ACTOR", "")
    expression = rule(actor)
    tenant, headers = admin(client)
    rules = expect(
        client.get("/v1/admin/policies", headers=headers), 200, "Policies"
    ).json()
    require(
        len(rules) == 1
        and rules[0]["enabled"] is True
        and rules[0]["effect"] == "allow"
        and rules[0]["cel_expression"] == expression,
        "Expected only the synthetic reader rule.",
    )
    policy_id = str(UUID(rules[0]["id"]))
    print(
        "This sends two synthetic requests, records audit events and may update Redis counters."
    )
    require(input("Type TEST READER to continue: ") == "TEST READER", "Cancelled.")
    token = secret("Reader API key")
    require(token != headers["X-API-Key"], "Use a separate reader key.")
    events = {}
    for customer, effect, status in (
        ("demo-002", "deny", 403),
        ("demo-001", "allow", 200),
    ):
        body = {
            "tenant_id": tenant,
            "actor_id": actor,
            "actor_role": "reader",
            "environment": "test",
            "tool_name": TOOL,
            "arguments": {"customer_id": customer},
            "estimated_cost_usd": 0.0,
        }
        response = client.post(
            "/v1/mcp/invoke", headers={"X-API-Key": token}, json=body
        )
        data = expect(response, status, effect).json()
        decision = data["policy_decision"]
        require(decision["effect"] == effect, "Wrong policy decision.")
        event = str(UUID(data["audit_event_id"]))
        require(event not in events, "Duplicate event ID.")
        events[event] = effect
        if effect == "deny":
            require(
                decision["reason"] == "default_deny_no_matching_policy"
                and "result" not in data,
                "Expected default denial with no result.",
            )
            print("PASS default denial")
        else:
            require(
                decision["reason"] == "matched_allow"
                and decision["matched_policy_id"] == policy_id,
                "Unexpected allow rule.",
            )
            masked = {field: f"<{label}_1>" for field, label in MASKS.items()}
            require(
                data["result"] == {"customer_id": customer, **masked}
                and all(
                    data["pii_redaction"].get(label) == 1 for label in MASKS.values()
                ),
                "Profile or redaction mismatch. Response withheld.",
            )
            print("PASS allowed profile and three masked fields")
    rows = expect(
        client.get("/v1/admin/audit?limit=50", headers=headers), 200, "Audit"
    ).json()
    for key, effect in events.items():
        matches = [row for row in rows if row["id"] == key]
        require(
            len(matches) == 1
            and matches[0]["tenant_id"] == tenant
            and matches[0]["actor_id"] == actor
            and matches[0]["tool_name"] == TOOL
            and matches[0]["decision"] == effect,
            "Missing or mismatched audit record.",
        )
    chain = expect(
        client.post("/v1/admin/audit/verify", headers=headers), 200, "Chain"
    ).json()
    require(
        chain["status"] == "valid"
        and chain["verified"] is True
        and chain["event_count"] >= 2
        and chain["anchor_status"] in ("verified", "not_anchored")
        and chain["tail_truncation_detected"] is False
        and chain["anchor_mismatch"] is False,
        "Audit verification incomplete.",
    )
    print(
        "PASS both audit events and internal chain. External anchor:",
        chain["anchor_status"],
    )


if __name__ == "__main__":
    raise SystemExit(run(check))
