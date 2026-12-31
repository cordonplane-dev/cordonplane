"""Read-only, finite readiness sampling for BIZ-02."""

import argparse
import json
import math
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import httpx


def gateway_url(value):
    error = argparse.ArgumentTypeError(
        "Expected an HTTP(S) gateway URL without credentials, query or fragment."
    )
    try:
        url = httpx.URL(value)
    except (httpx.InvalidURL, ValueError):
        raise error from None
    if (
        url.scheme not in ("http", "https")
        or not url.host
        or url.userinfo
        or any(c in value for c in "@?#\\")
        or any(c.isspace() for c in value)
        or (url.port is not None and not 0 < url.port <= 65535)
    ):
        raise error
    return str(url).rstrip("/")


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--gateway-url", required=True, type=gateway_url)
    parser.add_argument("--samples", type=int, default=12)
    parser.add_argument("--interval-seconds", type=float, default=5.0)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--max-failures", type=int, default=0)
    parser.add_argument("--include-healthz", action="store_true")
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args(argv)
    if args.samples < 1 or args.max_failures < 0:
        parser.error("Require --samples >= 1 and --max-failures >= 0")
    if not math.isfinite(args.interval_seconds) or args.interval_seconds < 0:
        parser.error("--interval-seconds must be finite and nonnegative")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be finite and positive")
    return args


def dependencies(response):
    try:
        data = response.json()
    except (ValueError, RecursionError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        name: data[name]
        for name in ("database", "redis")
        if data.get(name) in ("ok", "unavailable")
    }


def probe(client, endpoint, clock):
    result = {"timestamp": datetime.now(UTC).isoformat(), "status_code": None}
    start = clock()
    try:
        response = client.get(endpoint)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        result["exception"] = type(exc).__name__
    finally:
        result["latency_ms"] = round((clock() - start) * 1000, 3)
    if "exception" not in result:
        result["status_code"] = response.status_code
        if endpoint == "readyz":
            result["dependencies"] = dependencies(response)
    return result


def summarize(records):
    times = sorted(row["latency_ms"] for row in records)
    total = len(times)
    counts = Counter(row.get("exception") or str(row["status_code"]) for row in records)
    return {
        "total": total,
        "ok": counts["200"],
        "failures": total - counts["200"],
        "counts": dict(counts),
        "latency_ms": {
            "p50": times[math.ceil(total * 0.50) - 1],
            "p95": times[math.ceil(total * 0.95) - 1],
            "max": times[-1],
        },
    }


def main(argv=None, *, transport=None, sleep=time.sleep, clock=time.monotonic):
    args = arguments(argv)
    endpoints = ("healthz", "readyz") if args.include_healthz else ("readyz",)
    samples = []
    with httpx.Client(
        base_url=args.gateway_url,
        timeout=args.timeout,
        transport=transport,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        for index in range(args.samples):
            if index:
                sleep(args.interval_seconds)
            samples.append({name: probe(client, name, clock) for name in endpoints})
    summary = {
        name: summarize([sample[name] for sample in samples]) for name in endpoints
    }
    print(json.dumps(summary, sort_keys=True))
    if args.json_out:
        report = {"summary": summary, "samples": samples}
        try:
            args.json_out.write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )
        except OSError:
            raise SystemExit("Could not write JSON report.") from None
    return int(summary["readyz"]["failures"] > args.max_failures)


if __name__ == "__main__":
    raise SystemExit(main())
