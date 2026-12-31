# CordonPlane observability

Use this overlay on one trusted Docker host for local, staging or self-hosted production. It is outside the free Render demo. The gateway exposes process-local metrics. Scrape each process separately if scaling out.

## Start

Start at the repository root with the base Compose prerequisites in place. Use a private Bash session with tracing disabled. Supply the existing gateway metrics token or a fresh high-entropy token for a new local gateway. The overlay passes this same value to the gateway and mounts a separate read-only copy for Prometheus. Starting it can recreate the gateway. Schedule that change on production hosts.

~~~bash
export OBSERVABILITY_DIR="$PWD/deploy/observability"
read -rsp 'Metrics token: ' METRICS_AUTH_TOKEN && echo
read -rsp 'Grafana admin password: ' GRAFANA_ADMIN_PASSWORD && echo
export METRICS_AUTH_TOKEN GRAFANA_ADMIN_PASSWORD
mkdir -p "$OBSERVABILITY_DIR/.secrets"
chmod 700 "$OBSERVABILITY_DIR/.secrets"
(umask 077 && printf '%s' "${METRICS_AUTH_TOKEN:?required}" > "$OBSERVABILITY_DIR/.secrets/metrics_token")
sudo chown 65534:65534 "$OBSERVABILITY_DIR/.secrets/metrics_token"
sudo chmod 400 "$OBSERVABILITY_DIR/.secrets/metrics_token"
stack() { docker compose -f docker-compose.yml -f "$OBSERVABILITY_DIR/docker-compose.yml" "$@"; }
stack config -q && stack up -d gateway prometheus grafana
~~~

For production, use `deploy/docker-compose.prod.yml` as the first file in the function, retaining the existing project name, domain and gateway environment file. Keep the absolute overlay directory. Match the restricted gateway configuration when setting the token. Rootless hosts must map file ownership to the Prometheus container user. Recreate the token file with the correct ownership on rotation and recreate both consumers. Keep shell variables available for Compose commands and unset them afterward. Avoid printing resolved Compose configuration. Grafana uses its initial password only when initializing its persistent database.

## Verify and stop

- Check [targets](http://127.0.0.1:9090/targets) for an UP gateway. The default target is `gateway:8000` on the shared default network. Edit `static_configs` in prometheus.yml for another internal address. Keep plain HTTP on a trusted network only. A 401 indicates a token mismatch. Production returns 404 when metrics are disabled.
- Check [alerts](http://127.0.0.1:9090/alerts) for seven loaded rules. Notification routing requires separate Alertmanager configuration. Tune the initial thresholds to your workload. Rates use five-minute windows. Readiness series need regular requests to `/readyz` from your existing health monitor.
- Sign in as admin at [Grafana](http://127.0.0.1:3001) and open **CordonPlane overview**. Allow two scrapes for rates. Pipeline overhead includes redaction and excludes upstream wait. Use an SSH tunnel for remote access.
- Stop monitoring with `stack stop grafana prometheus`. Named volumes retain history. Remove the overlay from future starts and reconcile gateway authentication with the base deployment before recreating the gateway.
- Configure `OTEL_EXPORTER_OTLP_ENDPOINT` separately using the [runbook](../../docs/RUNBOOK.md).
