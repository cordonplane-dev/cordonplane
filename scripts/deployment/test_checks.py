"""Offline contract checks using synthetic responses only."""

import os
import unittest
from unittest.mock import patch
from uuid import uuid4

import httpx

from . import common, verify_metrics, verify_reader


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.tenant = str(uuid4())
        self.policy = str(uuid4())
        self.rows = []
        self.failure = ""
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "WEB_URL": "https://web.invalid",
                    "CORDON_TENANT_ID": self.tenant,
                    "CORDON_READER_ACTOR": "tester",
                },
            )
        )
        self.enterContext(patch.object(common.sys.stdin, "isatty", return_value=True))
        self.enterContext(
            patch("getpass.getpass", side_effect=lambda prompt: prompt.split()[0])
        )
        self.enterContext(patch("builtins.input", return_value="TEST READER"))
        self.client = self.enterContext(
            httpx.Client(
                base_url="https://gateway.invalid",
                transport=httpx.MockTransport(self.reply),
            )
        )

    def reply(self, req):
        path = req.url.path
        self.assertEqual(req.url.host, "gateway.invalid")
        if path == "/metrics":
            self.assertNotIn("x-api-key", req.headers)
            if "authorization" not in req.headers:
                return httpx.Response(401, headers={"www-authenticate": "Bearer"})
            self.assertEqual(req.headers["authorization"], "Bearer Metrics")
            return httpx.Response(
                200,
                text="# TYPE cordonplane_requests_total counter",
                headers={} if self.failure else {"cache-control": "no-store"},
            )
        if path == "/v1/mcp/invoke":
            self.assertEqual(req.headers["x-api-key"], "Reader")
            allow = len(self.rows) == 1
            self.assertIn(b"demo-001" if allow else b"demo-002", req.content)
            effect = "allow" if allow else "deny"
            event = str(uuid4())
            self.rows.append(
                {
                    "id": event,
                    "tenant_id": self.tenant,
                    "actor_id": "tester",
                    "tool_name": "get_customer_profile",
                    "decision": effect,
                }
            )
            reason = "matched_allow" if allow else "default_deny_no_matching_policy"
            if self.failure == "deny":
                reason = "identity_mismatch"
            data = {
                "audit_event_id": event,
                "policy_decision": {
                    "effect": effect,
                    "matched_policy_id": self.policy,
                    "reason": reason,
                },
            }
            if allow:
                data.update(
                    result={
                        "customer_id": "demo-001",
                        "email": "<EMAIL_ADDRESS_1>",
                        "phone": "<PHONE_NUMBER_1>",
                        "ssn": "<US_SSN_1>",
                    },
                    pii_redaction={"EMAIL_ADDRESS": 1, "PHONE_NUMBER": 1, "US_SSN": 1},
                )
                if self.failure == "mask":
                    data["result"]["ssn"] = "unmasked"
            return httpx.Response(200 if allow else 403, json=data)
        self.assertEqual(req.headers["x-api-key"], "Admin")
        if path == "/v1/admin/me":
            return httpx.Response(
                200,
                headers={
                    "access-control-allow-origin": "wrong"
                    if self.failure == "cors"
                    else "https://web.invalid"
                },
                json={
                    "tenant_id": self.tenant,
                    "role": "admin",
                    "actor_type": "api_key",
                },
            )
        if path == "/v1/admin/policies":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": self.policy,
                        "effect": "allow",
                        "enabled": True,
                        "cel_expression": "true"
                        if self.failure == "policy"
                        else verify_reader.rule("tester"),
                    }
                ],
            )
        if path == "/v1/admin/audit":
            return httpx.Response(
                200, json=[] if self.failure == "audit" else self.rows
            )
        self.assertEqual(path, "/v1/admin/audit/verify")
        return httpx.Response(
            200,
            json={
                "status": "valid",
                "verified": self.failure != "chain",
                "event_count": 2,
                "anchor_status": "not_anchored",
                "tail_truncation_detected": False,
                "anchor_mismatch": False,
            },
        )

    def test_origins(self):
        for bad in [
            "http://example.invalid",
            "https://user@example.invalid",
            "https://example.invalid/path",
            "https://example.invalid/?test",
        ]:
            with (
                self.assertRaises(common.CheckError),
                patch.dict(os.environ, {"WEB_URL": bad}),
            ):
                common.origin("WEB_URL")

    def test_metrics(self):
        verify_metrics.check(self.client)
        self.failure = "cache"
        with self.assertRaises(common.CheckError):
            verify_metrics.check(self.client)

    def test_reader(self):
        verify_reader.check(self.client)
        self.assertEqual(len(self.rows), 2)

    def test_stop_on_mismatch(self):
        for fault, count in [
            ("cors", 0),
            ("policy", 0),
            ("deny", 1),
            ("mask", 2),
            ("audit", 2),
            ("chain", 2),
        ]:
            self.rows.clear()
            self.failure = fault
            with self.subTest(fault=fault), self.assertRaises(common.CheckError):
                verify_reader.check(self.client)
            self.assertEqual(len(self.rows), count)
