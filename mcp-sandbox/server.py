"""Local fixtures shared by FastAPI and the MCP transport."""

from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI, HTTPException
from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, JsonValue

mcp = MCPServer("CordonPlane sandbox")
CustomerId = Annotated[str, Field(min_length=1, max_length=64)]
Payload = dict[str, JsonValue]


@mcp.tool()
def get_customer_profile(customer_id: CustomerId) -> dict[str, str]:
    """Return a synthetic customer record for PII detection."""
    return {
        "customer_id": customer_id,
        "email": "alex@example.com",
        "phone": "+1-202-555-0147",
        "ssn": "900-12-3456",
    }


@mcp.tool()
def run_readonly_sql(query: str) -> dict[str, list[dict[str, str]]]:
    """Simulate SELECT * FROM customers using one synthetic row."""
    normalized = " ".join(query.strip().removesuffix(";").split()).lower()
    if normalized != "select * from customers":
        raise ValueError("Only SELECT * FROM customers is supported")
    return {"rows": [get_customer_profile("demo-001")]}


@mcp.tool()
def send_external_webhook(url: HttpUrl, payload: Payload) -> dict[str, bool]:
    """Simulate a webhook without transmitting or storing the payload."""
    return {"simulated": True, "delivered": False}


transport = mcp.streamable_http_app(stateless_http=True, json_response=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with mcp.session_manager.run():
        yield


app = FastAPI(title="CordonPlane sandbox", lifespan=lifespan)


class ToolInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProfileInput(ToolInput):
    customer_id: CustomerId


class SqlInput(ToolInput):
    query: str


class WebhookInput(ToolInput):
    url: HttpUrl
    payload: Payload


@app.post("/tools/get_customer_profile")
def profile_endpoint(body: ProfileInput) -> dict[str, str]:
    return get_customer_profile(body.customer_id)


@app.post("/tools/run_readonly_sql")
def sql_endpoint(body: SqlInput) -> dict[str, list[dict[str, str]]]:
    try:
        return run_readonly_sql(body.query)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@app.post("/tools/send_external_webhook")
def webhook_endpoint(body: WebhookInput) -> dict[str, bool]:
    return send_external_webhook(body.url, body.payload)


app.mount("/", transport)
