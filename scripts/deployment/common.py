"""Shared HTTPS and private input handling for deployment checks."""

import getpass
import os
import sys
import warnings
from uuid import UUID

import httpx


class CheckError(Exception):
    """Only use fixed messages and numeric status codes."""


def require(condition, message):
    if not condition:
        raise CheckError(message)


def origin(name):
    value = os.environ.get(name, "")
    url = httpx.URL(value)
    require(
        url.scheme == "https"
        and url.host
        and not url.userinfo
        and url.raw_path == b"/"
        and not url.fragment
        and "?" not in value
        and "#" not in value
        and "@" not in value,
        f"Set {name} to a bare HTTPS origin.",
    )
    return str(url).rstrip("/")


def secret(label):
    require(sys.stdin.isatty(), "Use an interactive terminal.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = getpass.getpass(label + " (hidden): ")
    require(
        value and value.isascii() and value.isprintable() and " " not in value,
        "Missing or invalid credential.",
    )
    return value


def expect(response, status, label):
    require(
        response.status_code == status,
        f"{label} HTTP {response.status_code}, expected {status}",
    )
    return response


def admin(client):
    tenant = str(UUID(os.environ.get("CORDON_TENANT_ID", "")))
    web = origin("WEB_URL")
    headers = {"X-API-Key": secret("Admin API key")}
    response = client.get("/v1/admin/me", headers={**headers, "Origin": web})
    data = expect(response, 200, "Identity").json()
    require(
        response.headers.get("access-control-allow-origin") == web,
        "Unexpected CORS origin.",
    )
    require(
        (data["tenant_id"], data["role"], data["actor_type"])
        == (tenant, "admin", "api_key"),
        "Unexpected tenant, role or authentication type.",
    )
    print("PASS admin identity and CORS origin")
    return tenant, headers


def run(check):
    try:
        require(len(sys.argv) == 1, "No command line arguments accepted.")
        gateway = origin("GATEWAY_URL")
        print("Verify this gateway before entering credentials:", gateway)
        with httpx.Client(
            base_url=gateway, timeout=150, trust_env=False, follow_redirects=False
        ) as client:
            check(client)
        return 0
    except CheckError as exc:
        print("STOP", exc)
    except (
        httpx.HTTPError,
        httpx.InvalidURL,
        ValueError,
        LookupError,
        TypeError,
        AttributeError,
        EOFError,
        OSError,
        getpass.GetPassWarning,
        KeyboardInterrupt,
    ) as exc:
        print(
            "STOP",
            type(exc).__name__,
            "Check settings, connectivity and response format.",
        )
    return 1
