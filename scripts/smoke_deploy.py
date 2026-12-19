"""Probe a deployed gateway without logging URLs, credentials or response bodies."""

import argparse
import math
import os
import re
import sys
from collections.abc import Sequence

import httpx

HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "deny",
    "referrer-policy": "no-referrer",
}


class SafeParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse can otherwise echo invalid arguments containing credentials.
        self.exit(2, "Invalid arguments. See --help for usage.\n")


def base_url(value: str) -> str:
    url = httpx.URL(value)
    if (
        url.scheme not in {"http", "https"}
        or not url.host
        or url.userinfo
        or url.query
        or url.fragment
    ):
        raise ValueError("Invalid base URL")
    return str(url).rstrip("/")


def main(
    argv: Sequence[str] | None = None, *, transport: httpx.BaseTransport | None = None
) -> int:
    parser = SafeParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--gateway-url", required=True)
    parser.add_argument("--web-url")
    parser.add_argument(
        "--admin-key",
        default=os.getenv("CORDON_ADMIN_KEY"),
        help="Admin checks require HTTPS. Prefer CORDON_ADMIN_KEY to avoid shell history.",
    )
    parser.add_argument("--timeout", type=float, default=15)
    args = parser.parse_args(argv)
    try:
        gateway = base_url(args.gateway_url)
        web = base_url(args.web_url) if args.web_url is not None else None
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise ValueError
        if args.admin_key is not None and (
            not re.fullmatch(r"[A-Za-z0-9._~+/-]{1,512}={0,2}", args.admin_key)
            or not gateway.startswith("https://")
        ):
            raise ValueError
    except (ValueError, httpx.InvalidURL):
        print(
            "Invalid URL, timeout or credential. Admin checks require HTTPS.",
            file=sys.stderr,
        )
        return 2

    failures = []
    with httpx.Client(
        transport=transport,
        timeout=args.timeout,
        trust_env=False,
        follow_redirects=False,
    ) as client:

        def check(label: str, path: str, *, admin: bool = False) -> None:
            is_web = label == "web"
            verify = path.endswith("/verify")
            expected = {401, 403} if label == "anonymous" else {200}
            try:
                response = client.request(
                    "POST" if verify else "GET",
                    web if is_web else gateway + path,
                    headers={"X-API-Key": args.admin_key} if admin else {},
                )
                errors = []
                if response.status_code not in expected:
                    errors.append(f"HTTP {response.status_code}")
                if not is_web:
                    required = HEADERS.copy()
                    if path.startswith("/v1/"):
                        required["cache-control"] = "no-store"
                    for name, value in required.items():
                        if response.headers.get(name, "").lower() != value:
                            errors.append(name)
                    if gateway.startswith("https://") and not re.search(
                        r"(?i)(?:^|;)\s*max-age=[1-9]\d*(?:;|$)",
                        response.headers.get("strict-transport-security", ""),
                    ):
                        errors.append("HSTS")
                if admin and response.status_code == 200:
                    data = response.json()
                    if verify:
                        if (
                            not isinstance(data, dict)
                            or data.get("status") != "valid"
                            or data.get("verified", True) is not True
                        ):
                            errors.append("audit verification failed")
                    elif not isinstance(data, list):
                        errors.append("invalid policy response")
            except (httpx.HTTPError, ValueError, httpx.InvalidURL):
                errors = ["request or response failed"]
            if errors:
                failures.append(f"{label} ({', '.join(errors)})")
            else:
                print(f"PASS {label}")

        check("liveness", "/healthz")
        check("readiness", "/readyz")
        check("anonymous", "/v1/admin/policies")
        if args.admin_key:
            check("policies", "/v1/admin/policies", admin=True)
            check("audit", "/v1/admin/audit/verify", admin=True)
        if web:
            check("web", "")
    if failures:
        print("FAILED " + ", ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
