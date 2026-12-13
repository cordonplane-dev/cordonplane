import socket

import pytest
from fastapi.testclient import TestClient

from server import app


@pytest.fixture(scope="module")
def client():
    def block_network(*args, **kwargs):
        pytest.fail("Sandbox attempted a network connection")

    # Windows asyncio needs its local socket pair during startup.
    with (
        TestClient(app, base_url="http://127.0.0.1:8000") as client,
        pytest.MonkeyPatch.context() as guard,
    ):
        guard.setattr(socket.socket, "connect", block_network)
        guard.setattr(socket, "getaddrinfo", block_network)
        yield client


def test_profile(client):
    response = client.post("/tools/get_customer_profile", json={"customer_id": "42"})
    assert response.status_code == 200
    assert response.json() == {
        "customer_id": "42",
        "email": "alex@example.com",
        "phone": "+1-202-555-0147",
        "ssn": "900-12-3456",
    }


def test_readonly_sql(client):
    response = client.post(
        "/tools/run_readonly_sql", json={"query": "SELECT * FROM customers;"}
    )
    assert response.status_code == 200
    assert response.json()["rows"][0]["customer_id"] == "demo-001"


@pytest.mark.parametrize(
    "query", ["DELETE FROM customers", "SELECT * FROM customers; SELECT 1"]
)
def test_unsupported_sql(client, query):
    assert (
        client.post("/tools/run_readonly_sql", json={"query": query}).status_code == 422
    )


def test_webhook(client):
    body = {"url": "https://example.invalid/hook", "payload": {"private": "fixture"}}
    response = client.post("/tools/send_external_webhook", json=body)
    assert response.status_code == 200
    assert response.json() == {"simulated": True, "delivered": False}


def test_mcp_tools(client):
    def rpc(method, params):
        response = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        )
        assert response.status_code == 200, response.text
        return response.json()["result"]

    tools = rpc("tools/list", {})["tools"]
    assert {tool["name"] for tool in tools} == {
        "get_customer_profile",
        "run_readonly_sql",
        "send_external_webhook",
    }
    result = rpc(
        "tools/call",
        {"name": "get_customer_profile", "arguments": {"customer_id": "42"}},
    )
    assert result["structuredContent"]["email"] == "alex@example.com"
