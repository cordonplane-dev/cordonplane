import json
import re
from collections import Counter
from pathlib import Path

import yaml

from app.core import metrics

ROOT = Path(__file__).resolve().parents[2] / "deploy/observability"
UID = "cordonplane-prometheus"


def config(name):
    return yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))


def dashboard():
    return json.loads(
        (ROOT / "grafana/dashboards/cordonplane-overview.json").read_text(
            encoding="utf-8"
        )
    )


def test_provisioning():
    for path in ROOT.rglob("*"):
        if ".secrets" in path.parts or not path.is_file():
            continue
        if path.suffix in {".yaml", ".yml"}:
            assert isinstance(config(path), dict)
        content = path.read_text(encoding="utf-8")
        assert not re.search(r"(?i)\bbearer[ \t]+\S|:latest\b", content), path
    (source,) = config("grafana/provisioning/datasources/prometheus.yml")["datasources"]
    assert source["uid"] == UID and source["url"] == "http://prometheus:9090"
    (provider,) = config("grafana/provisioning/dashboards/dashboards.yml")["providers"]
    assert provider["options"]["path"] == "/var/lib/grafana/dashboards"
    panels = dashboard()["panels"]
    assert len(panels) == 8
    for panel in panels:
        assert panel["datasource"]["uid"] == UID
        assert panel["targets"]
        assert all(t["datasource"]["uid"] == UID for t in panel["targets"])


def test_scrape_auth_and_bindings():
    prom = config("prometheus.yml")
    assert prom["rule_files"] == ["alerts.yml"]
    (job,) = prom["scrape_configs"]
    assert job["metrics_path"] == "/metrics"
    assert job["authorization"] == {
        "type": "Bearer",
        "credentials_file": "/run/secrets/metrics_token",
    }
    assert not {"basic_auth", "bearer_token", "oauth2", "http_headers"} & job.keys()
    assert job["static_configs"] == [{"targets": ["gateway:8000"]}]
    services = config("docker-compose.yml")["services"]
    assert services["gateway"]["environment"] == {
        "METRICS_AUTH_TOKEN": "${METRICS_AUTH_TOKEN:?set METRICS_AUTH_TOKEN}"
    }
    assert any(
        v.endswith("/.secrets/metrics_token:/run/secrets/metrics_token:ro")
        for v in services["prometheus"]["volumes"]
    )
    assert services["grafana"]["environment"] == {
        "GF_SECURITY_ADMIN_PASSWORD": "${GRAFANA_ADMIN_PASSWORD:?set GRAFANA_ADMIN_PASSWORD}",
        "GF_USERS_ALLOW_SIGN_UP": "false",
        "GF_AUTH_ANONYMOUS_ENABLED": "false",
    }
    for name, service in services.items():
        assert "network_mode" not in service
        for port in service.get("ports", []):
            assert re.fullmatch(r"127\.0\.0\.1:\d+:\d+", port)
        if name in {"grafana", "prometheus"}:
            assert service["ports"]
            assert re.search(r":v?\d+\.\d+\.\d+$", service["image"])


def test_queries_match_exposition(monkeypatch):
    monkeypatch.setattr(
        metrics, "_requests", Counter({("/fixture", "none", "allow", "2xx"): 1})
    )
    series = {}
    for line in metrics.render().splitlines():
        if line.startswith("#"):
            continue
        sample = line.split()[0]
        series[sample.split("{")[0]] = set(re.findall(r'(\w+)="', sample))
    rules = config("alerts.yml")["groups"][0]["rules"]
    assert len(rules) == 7
    queries = [(rule["expr"], "") for rule in rules]
    queries.extend(
        (target["expr"], target["legendFormat"])
        for panel in dashboard()["panels"]
        for target in panel["targets"]
    )
    used = set()
    for expr, legend in queries:
        assert not re.search(r"tenant_id|request_id", expr + legend)
        names = set(re.findall(r"\bcordonplane_\w+", expr))
        assert names or 'up{job="cordonplane"}' in expr
        assert names <= series.keys()
        used.update(names)
        labels = set(re.findall(r"(\w+)\s*(?:=|!)", expr))
        labels.update(re.findall(r"{{(\w+)}}", legend))
        for group in re.findall(r"\bby\s*\(([^)]*)\)", expr):
            labels.update(part.strip() for part in group.split(","))
        for name in names:
            assert labels <= series[name] | {"job", "instance"}, expr
    assert used == {name for name in series if name.endswith(("_total", "_bucket"))}
