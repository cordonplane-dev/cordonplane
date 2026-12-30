"""Check metrics access without displaying metric samples."""

from .common import expect, require, run, secret


def check(client):
    response = expect(client.get("/metrics"), 401, "Anonymous metrics")
    require(
        response.headers.get("www-authenticate", "").lower() == "bearer"
        and not response.content,
        "Unexpected anonymous metrics response.",
    )
    print("PASS anonymous metrics denied")
    token = secret("Metrics bearer token")
    response = expect(
        client.get("/metrics", headers={"Authorization": "Bearer " + token}),
        200,
        "Authenticated metrics",
    )
    require(
        "# TYPE cordonplane_requests_total counter" in response.text.splitlines()
        and "no-store"
        in [
            v.strip().lower()
            for v in response.headers.get("cache-control", "").split(",")
        ],
        "Missing request counter or no-store directive.",
    )
    print("PASS authenticated metrics, counter and no-store")


if __name__ == "__main__":
    raise SystemExit(run(check))
