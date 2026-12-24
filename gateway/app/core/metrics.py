"""Process-local Prometheus exposition. Only fixed enums and route templates are labels."""

from collections import Counter
from threading import Lock

from app.core.telemetry import Observation, current

_lock = Lock()
_requests: Counter[tuple[str, str, str, str]] = Counter()
_entities = {
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "US_SSN",
    "CREDIT_CARD",
    "API_KEY",
    "GITHUB_TOKEN",
    "AWS_ACCESS_KEY",
    "BEARER_TOKEN",
    "other",
}
_reasons = {"budget_exceeded", "budget_unavailable", "rate_limit_exceeded"}
_statuses = {"pending", "approved", "consumed", "expired", "rejected"}
_extras = {
    "pii_redactions_total": (
        "entity_type",
        Counter(dict.fromkeys(sorted(_entities), 0)),
    ),
    "budget_rejections_total": ("reason", Counter(dict.fromkeys(sorted(_reasons), 0))),
    "hitl_events_total": ("status", Counter(dict.fromkeys(sorted(_statuses), 0))),
}
_limits = (
    0.001,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    30.0,
    60.0,
)


class Histogram:
    def __init__(self) -> None:
        self.total = 0.0
        self.count = 0
        self.buckets = dict.fromkeys(_limits, 0)

    def observe(self, value: float) -> None:
        self.total += value
        self.count += 1
        for limit in _limits:
            if value <= limit:
                self.buckets[limit] += 1

    def lines(self, name: str, dependency: str = "") -> list[str]:
        label = f'dependency="{dependency}"' if dependency else ""
        prefix = label + "," if label else ""
        suffix = "{" + label + "}" if label else ""
        return [
            *[
                f'{name}_bucket{{{prefix}le="{limit}"}} {count}'
                for limit, count in self.buckets.items()
            ],
            f'{name}_bucket{{{prefix}le="+Inf"}} {self.count}',
            f"{name}_count{suffix} {self.count}",
            f"{name}_sum{suffix} {self.total}",
        ]


_duration = Histogram()
_pipeline = Histogram()
_readiness = {dependency: Histogram() for dependency in ("database", "redis")}
_failures = {
    (dependency, reason): 0
    for dependency in _readiness
    for reason in ("deadline", "timeout", "connection", "negative", "error")
}


def observe_readiness(dependency: str, reason: str, elapsed: float) -> None:
    with _lock:
        _readiness[dependency].observe(elapsed)
        if (dependency, reason) in _failures:
            _failures[dependency, reason] += 1


def outcome(decision: str, reason: str, counts: dict[str, int]) -> None:
    obs = current.get()
    if obs:
        obs.decision = decision
    with _lock:
        for entity, count in counts.items():
            _extras["pii_redactions_total"][1][
                entity if entity in _entities else "other"
            ] += count
        if reason in _reasons:
            _extras["budget_rejections_total"][1][reason] += 1


def hitl(status: str, count: int = 1) -> None:
    if status in _statuses and count > 0:
        with _lock:
            _extras["hitl_events_total"][1][status] += count


def observe(obs: Observation, elapsed: float) -> None:
    provider = {
        "/v1/chat/completions": "openai",
        "/v1/messages": "anthropic",
        "/v1/mcp/invoke": "mcp",
    }.get(obs.route, "none")
    with _lock:
        _requests[obs.route, provider, obs.decision, f"{obs.status_code // 100}xx"] += 1
        _duration.observe(elapsed)
        _pipeline.observe(max(0.0, elapsed - obs.upstream))


def render() -> str:
    with _lock:
        lines = ["# TYPE cordonplane_requests_total counter"]
        for (route, provider, decision, status), count in _requests.items():
            lines.append(
                f'cordonplane_requests_total{{route="{route}",provider="{provider}",decision="{decision}",status_class="{status}"}} {count}'
            )
        for name, histogram in (
            ("cordonplane_request_duration_seconds", _duration),
            ("cordonplane_pipeline_overhead_seconds", _pipeline),
        ):
            lines.append(f"# TYPE {name} histogram")
            lines.extend(histogram.lines(name))
        name = "cordonplane_readiness_duration_seconds"
        lines.append(f"# TYPE {name} histogram")
        for dependency, histogram in _readiness.items():
            lines.extend(histogram.lines(name, dependency))
        lines.append("# TYPE cordonplane_readiness_failures_total counter")
        for (dependency, reason), count in _failures.items():
            lines.append(
                f'cordonplane_readiness_failures_total{{dependency="{dependency}",reason="{reason}"}} {count}'
            )
        for name, (label, counts) in _extras.items():
            lines.append(f"# TYPE cordonplane_{name} counter")
            lines.extend(
                f'cordonplane_{name}{{{label}="{key}"}} {count}'
                for key, count in counts.items()
            )
    return "\n".join(lines) + "\n"
