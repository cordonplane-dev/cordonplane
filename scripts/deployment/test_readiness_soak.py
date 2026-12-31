"""Offline readiness checks with synthetic timings and responses."""

import json
from datetime import datetime, timedelta
from unittest.mock import Mock, call

import httpx
import pytest

from . import readiness_soak

URL = "http://gateway.invalid/base/"
SECRET = "sensitive-fixture-value"


def run_probe(tmp_path, capsys, replies, *options, durations=None):
    output = tmp_path / "report.json"
    sleep = Mock()
    paths = []
    queue = iter(replies)
    durations = durations or [1] * len(replies)
    ticks = iter(tick for ms in durations for tick in (0, ms / 1000))

    def handle(request):
        assert request.method == "GET"
        paths.append(request.url.path)
        reply = next(queue)
        if isinstance(reply, Exception):
            raise reply
        return reply

    count = len(replies) // (2 if "--include-healthz" in options else 1)
    code = readiness_soak.main(
        [
            "--gateway-url",
            URL,
            "--samples",
            str(count),
            "--json-out",
            str(output),
            *options,
        ],
        transport=httpx.MockTransport(handle),
        sleep=sleep,
        clock=lambda: next(ticks),
    )
    captured = capsys.readouterr()
    text = output.read_text(encoding="utf-8")
    assert SECRET not in text + captured.out + captured.err
    report = json.loads(text)
    assert json.loads(captured.out) == report["summary"]
    assert sleep.call_args_list == [call(5.0)] * (count - 1)
    return code, report, paths


def test_nearest_rank(tmp_path, capsys):
    healthy = {"database": "ok", "redis": "ok"}
    replies = [httpx.Response(200, json=healthy) for _ in range(20)]
    code, report, paths = run_probe(
        tmp_path, capsys, replies, durations=range(20, 0, -1)
    )
    assert code == 0
    assert paths == ["/base/readyz"] * 20
    assert report["summary"]["readyz"] == {
        "total": 20,
        "ok": 20,
        "failures": 0,
        "counts": {"200": 20},
        "latency_ms": {"p50": 10, "p95": 19, "max": 20},
    }
    first = report["samples"][0]["readyz"]
    assert datetime.fromisoformat(first["timestamp"]).utcoffset() == timedelta(0)
    assert first["dependencies"] == healthy


@pytest.mark.parametrize("limit,expected", [(0, 1), (1, 0), (2, 0)])
def test_failure_threshold(tmp_path, capsys, limit, expected):
    body = {"database": "unavailable", "redis": "ok", "token": SECRET}
    replies = [httpx.Response(200), httpx.Response(503, json=body), httpx.Response(200)]
    code, report, _ = run_probe(tmp_path, capsys, replies, "--max-failures", str(limit))
    assert code == expected
    summary = report["summary"]["readyz"]
    assert summary["counts"] == {"200": 2, "503": 1}
    assert summary["failures"] == 1
    assert report["samples"][1]["readyz"]["dependencies"] == {
        "database": "unavailable",
        "redis": "ok",
    }


def test_sanitized_failures(tmp_path, capsys):
    replies = [
        httpx.ReadTimeout(SECRET),
        httpx.Response(503, text=SECRET, headers={"X-Detail": SECRET}),
        httpx.Response(503, json={"redis": SECRET, "database": [SECRET]}),
        httpx.Response(302, headers={"Location": "https://redirect.invalid"}),
    ]
    code, report, paths = run_probe(tmp_path, capsys, replies)
    assert code == 1
    assert paths == ["/base/readyz"] * 4
    assert report["summary"]["readyz"]["counts"] == {
        "ReadTimeout": 1,
        "503": 2,
        "302": 1,
    }
    timeout = report["samples"][0]["readyz"]
    assert timeout["status_code"] is None
    assert timeout["exception"] == "ReadTimeout"
    for sample in report["samples"][1:]:
        assert sample["readyz"]["dependencies"] == {}


def test_health_before_readiness(tmp_path, capsys):
    replies = [httpx.Response(status) for status in (503, 200, 200, 200)]
    code, report, paths = run_probe(tmp_path, capsys, replies, "--include-healthz")
    assert paths == ["/base/healthz", "/base/readyz"] * 2
    assert code == 0
    assert report["summary"]["healthz"]["failures"] == 1
    assert report["summary"]["readyz"]["ok"] == 2
    assert report["samples"][0]["healthz"]["status_code"] == 503


@pytest.mark.parametrize(
    "value",
    [
        "ftp://host",
        "https://",
        "https://user:pass@host",
        "https://host?q=secret",
        "https://host#fragment",
        "https://host:99999",
    ],
)
def test_invalid_url(value):
    with pytest.raises(SystemExit) as exc:
        readiness_soak.main(
            ["--gateway-url", value], transport=httpx.MockTransport(pytest.fail)
        )
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "flag,value",
    [
        ("--samples", "0"),
        ("--interval-seconds", "-1"),
        ("--timeout", "0"),
        ("--max-failures", "-1"),
        ("--timeout", "nan"),
        ("--interval-seconds", "inf"),
    ],
)
def test_invalid_bounds(flag, value):
    with pytest.raises(SystemExit) as exc:
        readiness_soak.main(
            ["--gateway-url", URL, flag, value],
            transport=httpx.MockTransport(pytest.fail),
        )
    assert exc.value.code == 2
