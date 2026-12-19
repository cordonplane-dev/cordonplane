from fastapi import Request, Response
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import JSONResponse

from app.core.telemetry import current, span
from app.middleware.auth import authenticate


async def request_context(
    request: Request, call_next: RequestResponseEndpoint
) -> Response:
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
                    or request.headers.get("x-api-key", "").lower().startswith("sk-")
                )
                principal = (
                    None if raw_provider_key else await authenticate(request.headers)
                )
            if principal is None:
                return JSONResponse(
                    {"detail": "Unauthorized"},
                    status_code=401,
                    headers={
                        "WWW-Authenticate": "Bearer",
                    },
                )
            request.state.principal = principal
            if obs := current.get():
                obs.tenant_id = str(principal.tenant_id)
        response = await call_next(request)
    except Exception:  # noqa: BLE001 - Dependency failures must not reveal credentials.
        response = JSONResponse({"detail": "Gateway unavailable"}, status_code=503)
    return response
