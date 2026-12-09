# Local Prometheus + Grafana for `--prometheus`

A Docker Compose environment for trying tlschecker's Prometheus export end to
end: a Pushgateway that tlschecker pushes to, Prometheus scraping it, and
Grafana with the Prometheus datasource and
[`../grafana-dashboard.json`](../grafana-dashboard.json) already provisioned.

> **Local use only.** Nothing is authenticated: Grafana keeps its default
> `admin`/`admin` login and lets anonymous visitors view dashboards, and the
> Pushgateway accepts pushes from anyone who can reach it. Every port is bound
> to `127.0.0.1`. Do not expose it.

| Service     | URL                     |
|-------------|-------------------------|
| Pushgateway | <http://localhost:9091> |
| Prometheus  | <http://localhost:9090> |
| Grafana     | <http://localhost:3000> (opens on the tlschecker dashboard) |

## Run it

From this folder:

```sh
docker compose up -d
```

Then push some results from the repository root. `--scan` adds the
post-quantum support gauges and the accepted key exchanges, `--check-revocation`
the revocation status, and `--min-validity` the min-validity gauge (it also
makes every certificate with fewer days left Critical, as on the command line):

```sh
cargo run -- --prometheus --prometheus-address http://localhost:9091 \
  --scan --pq-check --check-revocation --min-validity 30 --fail-on never \
  -o summary cloudflare.com google.com github.com example.com \
  expired.badssl.com revoked.badssl.com self-signed.badssl.com
```

Without a Rust toolchain, the `tlschecker` service runs an image built from
this checkout and pushes to the gateway by its service name. Build it first
(a few minutes the first time), so the build output does not mix with the
report:

```sh
docker compose build tlschecker
```

```sh
docker compose run --rm tlschecker --prometheus \
  --prometheus-address http://pushgateway:9091 --scan -o summary example.com
```

Prometheus scrapes the gateway every 15 seconds, so the tiles and tables fill
in within half a minute and the over-time panels within a minute or two.
Those panels draw one point per query step, and Grafana sizes the step from
the time range: the default 24 hours gives a step of a minute or two, while
90 days gives two hours, and they stay empty until Prometheus has history
older than the newest step. Hosts checked without `--scan` show "unknown" in the
post-quantum support columns: the scan gauges are absent rather than `0` when
nothing established them.

Each push replaces that host's series; the gateway keeps them until it
restarts, so hosts from earlier runs stay on the dashboard. To start over:

```sh
docker compose down -v
```

(`-v` also drops Prometheus' history; without it, the gateway's state and any
dashboard edits saved in Grafana are lost, and the history is kept.)

If a port is already taken (another Grafana on 3000, say), change the host
side of that service's `ports` entry in `compose.yaml`, and the
`--prometheus-address` you push to for 9091.

## What is in it

- `compose.yaml`: pinned images; Grafana with anonymous viewer access and the
  dashboard as its home page.
- `prometheus.yml`: one scrape job for the gateway with `honor_labels: true`,
  so the `job="tlschecker"` and `instance="<host>[:port]"` labels tlschecker
  pushes survive the scrape. Every dashboard query relies on them.
- `grafana/provisioning/`: the datasource (uid `prometheus`) and a file
  provider that loads `../grafana-dashboard.json`. After editing that file,
  run `docker compose restart grafana`.

The alert rules in [`../prometheus-alerts.yaml`](../prometheus-alerts.yaml)
are a Prometheus Operator `PrometheusRule` and are not loaded here.
