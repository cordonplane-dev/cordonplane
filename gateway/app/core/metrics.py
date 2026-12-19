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

    def lines(self, name: str) -> list[str]:
        return [
            f"# TYPE {name} histogram",
            *[
                f'{name}_bucket{{le="{limit}"}} {count}'
                for limit, count in self.buckets.items()
            ],
            f'{name}_bucket{{le="+Inf"}} {self.count}',
            f"{name}_count {self.count}",
            f"{name}_sum {self.total}",
        ]


_duration = Histogram()
_pipeline = Histogram()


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
        lines.extend(_duration.lines("cordonplane_request_duration_seconds"))
        lines.extend(_pipeline.lines("cordonplane_pipeline_overhead_seconds"))
        for name, (label, counts) in _extras.items():
            lines.append(f"# TYPE cordonplane_{name} counter")
            lines.extend(
                f'cordonplane_{name}{{{label}="{key}"}} {count}'
                for key, count in counts.items()
            )
    return "\n".join(lines) + "\n"
