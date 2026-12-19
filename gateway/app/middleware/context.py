from fastapi import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.telemetry import current, span
from app.middleware.auth import authenticate


class RequestContext:
    """Authenticate inline, without buffering or rescheduling streamed responses."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        started = False

        async def respond(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            if request.url.path.startswith("/v1/admin/") or (
                request.method == "POST"
                and request.url.path
                in {"/v1/mcp/invoke", "/v1/chat/completions", "/v1/messages"}
            ):
                with span("auth"):
                    raw_provider_key = request.url.path in {
                        "/v1/chat/completions",
                        "/v1/messages",
                    } and (
                        request.headers.get("authorization", "")
                        .lower()
                        .startswith("bearer sk-")
                        or request.headers.get("x-api-key", "")
                        .lower()
                        .startswith("sk-")
                    )
                    principal = (
                        None
                        if raw_provider_key
                        else await authenticate(request.headers)
                    )
                if principal is None:
                    await JSONResponse(
                        {"detail": "Unauthorized"},
                        status_code=401,
                        headers={
                            "WWW-Authenticate": "Bearer",
                        },
                    )(scope, receive, respond)
                    return
                request.state.principal = principal
                if obs := current.get():
                    obs.tenant_id = str(principal.tenant_id)
            await self.app(scope, receive, respond)
        except Exception:
            if started:
                raise
            await JSONResponse({"detail": "Gateway unavailable"}, status_code=503)(
                scope, receive, send
            )
