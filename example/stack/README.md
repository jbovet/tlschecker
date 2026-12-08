# Observability test stack

A local stack to try the Kubernetes monitoring examples in `example/` before
deploying them, and to compare them before and after a change:

- **TLS fixtures**: one `openssl s_server` per case, with certificates from a
  test CA, generated on every start and dated relative to now.
- **Pushgateway, Prometheus and Alertmanager**: Prometheus loads the rules from
  `example/prometheus-alerts.yaml` (the PrometheusRule's `spec`) and sends
  alerts to Alertmanager.
- **Grafana**: `example/grafana-dashboard.json` is provisioned as the home
  dashboard. Anonymous access is Admin, so every port is published on
  127.0.0.1 only.
- **tlschecker**: built from this checkout and run on demand. It trusts only
  the test CA and pushes its results to the Pushgateway.

Needs Docker with Compose, `curl` and `jq`.

## Fixtures

| Host | Case | tlschecker status |
|---|---|---|
| `tls-ok` | 90-day certificate, post-quantum key exchange | healthy |
| `tls-classical` | same, classical key exchange only (x25519) | healthy, `classical-key-exchange` (Info) |
| `tls-weakdhe` | TLS 1.2 with 1024-bit DHE only | warning |
| `tls-expiring` | 90-day certificate, 5 days left | critical |
| `tls-expired` | expired 5 days ago | critical |
| `tls-shortlived` | 6-day certificate, 5 days left | healthy |
| `tls-selfsigned` | self-signed | warning |
| `tls-down` | no such host | not checked |

## Compare before and after

```sh
./check.sh --ref main     # main's example files     -> out/main
./check.sh                # the working tree's files -> out/worktree
diff -r -x example -x tlschecker.json -x '*.log' out/main out/worktree
```

Each run starts from an empty stack, runs tlschecker once and writes the
following to `out/<label>/`:

| File | Content |
|---|---|
| `summary.md` | one row per host: tlschecker's status, its findings and the alerts that fired for it |
| `alerts.txt` | every alert Prometheus produced, with its rendered summary and description |
| `alertmanager.txt` | what Alertmanager received |
| `dashboard.txt` | every dashboard panel's queries, evaluated against the run |
| `pushgateway.prom` | the `tlschecker_*` series that were pushed |
| `promtool.txt` | `promtool check rules` on the example rules |
| `tlschecker.json`, `tlschecker.stderr`, `tlschecker.exit` | the run itself |

Two runs on the same files give the same output, except `tlschecker.json`
(fresh certificates every run) and the `*.log` files; `example/` holds the
`--ref` files. The diff above leaves those out, so it only shows what a change
did.

Every alert's `for:` is set to `0s` in the stack, so alerts fire within
seconds. The stack checks what each expression matches; how long an alert
waits is left to the rule's own tests.

## Explore by hand

```sh
./check.sh --keep         # leave the stack running after the run
open http://localhost:3000   # Grafana; Prometheus on :9090, Alertmanager on :9093
docker compose run --rm tlschecker   # push another run
docker compose down -v               # stop and remove everything
```

Ports can be moved with `GRAFANA_PORT`, `PROMETHEUS_PORT`, `ALERTMANAGER_PORT`
and `PUSHGATEWAY_PORT`. `check.sh` rebuilds the tlschecker image from the
checkout on every run, so a change to the Rust code is picked up (the first
build takes a few minutes; later ones are cached). After `--keep`, rebuild by
hand with `docker compose --profile run build tlschecker`.
