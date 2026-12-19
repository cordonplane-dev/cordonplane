import httpx
import pytest
from scripts.smoke_deploy import main


@pytest.mark.parametrize(
    "failure",
    [
        "",
        "headers",
        "anonymous",
        "readiness",
        "audit",
        "timeout",
        "web",
        "redirect",
        "sink",
    ],
)
def test_smoke(capsys, failure):
    calls = []

    def handler(request):
        path = request.url.path
        admin = "x-api-key" in request.headers
        calls.append((request.method, path, admin))
        if request.url.host == "console.example":
            assert not admin
            return httpx.Response(503 if failure == "web" else 200)
        headers = {
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "strict-transport-security": "max-age=31536000",
            "cache-control": "no-store",
        }
        if failure == "headers":
            headers.pop("strict-transport-security")
        if path.endswith("policies"):
            if not admin:
                return httpx.Response(
                    200 if failure == "anonymous" else 401, headers=headers
                )
            if failure == "redirect":
                return httpx.Response(
                    302, headers={"location": "https://elsewhere.invalid"}
                )
            return httpx.Response(200, json=[], headers=headers)
        if path.endswith("verify"):
            if failure == "timeout":
                raise httpx.ReadTimeout("private-fixture")
            return httpx.Response(
                200,
                json={
                    "status": "tampered" if failure == "audit" else "valid",
                    "verified": failure != "sink",
                },
                headers=headers,
            )
        return httpx.Response(
            503 if failure == "readiness" and path.endswith("/readyz") else 200,
            headers=headers,
        )

    code = main(
        [
            "--gateway-url",
            "https://gw.example/api/",
            "--admin-key",
            "private-fixture",
            "--web-url",
            "https://console.example",
            "--timeout",
            "2",
        ],
        transport=httpx.MockTransport(handler),
    )
    assert code == int(bool(failure))
    assert len(calls) == 6
    assert ("POST", "/api/v1/admin/audit/verify", True) in calls
    assert ("GET", "/api/v1/admin/policies", False) in calls
    out, err = capsys.readouterr()
    assert "private-fixture" not in out + err
    assert ("FAILED" in err) == bool(failure)


def test_http_credentials_refused(capsys):
    assert (
        main(
            [
                "--gateway-url",
                "http://gateway.example",
                "--admin-key",
                "private-fixture",
            ]
        )
        == 2
    )
    assert "private-fixture" not in capsys.readouterr().err


def test_optional_checks_skipped(monkeypatch):
    monkeypatch.delenv("CORDON_ADMIN_KEY", raising=False)
    paths = []

    def handler(request):
        assert "x-api-key" not in request.headers
        paths.append(request.url.path)
        return httpx.Response(
            403 if request.url.path.startswith("/v1/") else 200,
            headers={
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "no-referrer",
                "cache-control": "no-store",
            },
        )

    assert (
        main(
            ["--gateway-url", "http://127.0.0.1:8001"],
            transport=httpx.MockTransport(handler),
        )
        == 0
    )
    assert paths == ["/healthz", "/readyz", "/v1/admin/policies"]
