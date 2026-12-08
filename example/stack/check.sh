#!/usr/bin/env bash
# Runs the observability stack end to end and captures what it shows, so the
# example alert rules and dashboard can be compared before and after a change.
#
#   ./check.sh                 # this checkout's example files -> out/worktree
#   ./check.sh --ref main      # main's example files          -> out/main
#   diff -r -x example -x tlschecker.json -x '*.log' out/main out/worktree
#
# Options:
#   --ref REF   load example/prometheus-alerts.yaml and example/grafana-dashboard.json
#               from git REF instead of the working tree
#   --keep      leave the stack running afterwards (Grafana on :3000)
#
# Every run starts from an empty stack (`down -v`), so runs are comparable, and
# rebuilds the tlschecker image from this checkout (cached when unchanged).
# Needs docker (with compose), curl and jq.
set -euo pipefail

cd "$(dirname "$0")"
repo=$(git rev-parse --show-toplevel)

ref="" keep=""
while [ $# -gt 0 ]; do
  case $1 in
    --ref) ref=${2:?--ref needs a git ref}; shift 2 ;;
    --keep) keep=1; shift ;;
    *) echo "usage: $0 [--ref REF] [--keep]" >&2; exit 2 ;;
  esac
done

prom=http://localhost:${PROMETHEUS_PORT:-9090}
am=http://localhost:${ALERTMANAGER_PORT:-9093}
grafana=http://localhost:${GRAFANA_PORT:-3000}

if [ -n "$ref" ]; then
  label=$(printf '%s' "$ref" | tr -c 'A-Za-z0-9._-' '_')
else
  label=worktree
fi
out=out/$label
rm -rf "$out"
mkdir -p "$out"
if [ -n "$ref" ]; then
  # Kept under $out: with --keep, Grafana still mounts it after this exits.
  git -C "$repo" archive "$ref" example/prometheus-alerts.yaml example/grafana-dashboard.json |
    tar -x -C "$out"
  export EXAMPLE_DIR=$PWD/$out/example
else
  unset EXAMPLE_DIR
fi
echo "==> example files: ${ref:-working tree}; results in example/stack/$out"

if [ -z "$keep" ]; then
  trap 'docker compose down -v >/dev/null 2>&1 || true' EXIT
fi

docker compose down -v >/dev/null 2>&1 || true
if ! docker compose up -d --build --wait >"$out/compose-up.log" 2>&1; then
  cat "$out/compose-up.log" >&2
  exit 1
fi

docker compose run --rm --no-deps --entrypoint promtool prometheus \
  check rules /rules/tlschecker.rules.yml 2>&1 | grep -v '^ Container ' >"$out/promtool.txt" || true

# Built apart: `run` would print the build progress to stdout, into the JSON.
echo "==> building tlschecker"
if ! docker compose --profile run build tlschecker >"$out/build.log" 2>&1; then
  cat "$out/build.log" >&2
  exit 1
fi

echo "==> running tlschecker"
status=0
docker compose run --rm tlschecker \
  >"$out/tlschecker.json" 2>"$out/tlschecker.stderr" || status=$?
# Workers finish in any order: sort so runs compare line by line.
grep -v '^ Container ' "$out/tlschecker.stderr" | sort -o "$out/tlschecker.stderr" || true
echo "$status" >"$out/tlschecker.exit"
if ! jq -e '.results' "$out/tlschecker.json" >/dev/null 2>&1; then
  echo "tlschecker produced no JSON (exit $status):" >&2
  cat "$out/tlschecker.stderr" >&2
  exit 1
fi
checked=$(jq '[.results[] | select(.outcome == "checked")] | length' "$out/tlschecker.json")

# Wait until Prometheus has every checked host, then for the rules and
# Alertmanager to catch up (5s evaluation and group intervals).
echo "==> waiting for Prometheus to see $checked host(s)"
for _ in $(seq 60); do
  seen=$(curl -fsS "$prom/api/v1/query" --data-urlencode 'query=count(tlschecker_verdict)' |
    jq -r '.data.result[0].value[1] // 0')
  [ "$seen" = "$checked" ] && break
  sleep 1
done
[ "$seen" = "$checked" ] || { echo "Prometheus saw $seen of $checked hosts" >&2; exit 1; }
sleep 15

# What the Pushgateway holds for tlschecker (timestamps dropped).
curl -fsS "${prom%:*}:${PUSHGATEWAY_PORT:-9091}/metrics" |
  grep -E '^tlschecker_' | sort >"$out/pushgateway.prom"

# Every alert the rules produce, with its rendered annotations.
curl -fsS "$prom/api/v1/alerts" | jq -r '
  .data.alerts | sort_by(.labels.alertname, .labels.instance)[] |
  "\(.labels.alertname) [\(.state)] \(.labels.instance // "-")\n  summary: \(.annotations.summary)\n  description: \(.annotations.description)"' \
  >"$out/alerts.txt"

# What Alertmanager received.
curl -fsS "$am/api/v2/alerts" | jq -r '
  sort_by(.labels.alertname, .labels.instance)[] |
  "\(.labels.alertname) \(.labels.instance // "-") severity=\(.labels.severity // "-") \(.status.state)"' \
  >"$out/alertmanager.txt"

# Every dashboard panel's queries (rows included), evaluated now. Template
# variables become `.*` (all values), Grafana's interval variables 5m. Values of
# queries over time() change every run, so only their series are listed.
dashboard=${EXAMPLE_DIR:-..}/grafana-dashboard.json
grafana_title=$(curl -fsS "$grafana/api/dashboards/uid/$(jq -r .uid "$dashboard")" | jq -r .dashboard.title)
{
  echo "dashboard provisioned: $grafana_title"
  jq -c '
    ([.templating.list[]?.name] | sort_by(-length)) as $vars |
    def substitute:
      gsub("\\$\\{?__(rate_interval|interval|range)\\}?"; "5m") |
      reduce $vars[] as $v (.; gsub("\\$\\{" + $v + "(:[a-z]+)?\\}|\\$" + $v; ".*"));
    [.. | objects | select(has("targets"))][] |
    {title, type, targets: [.targets[] | select(.expr != null) |
      {expr: (.expr | gsub("\\s+"; " ")), query: (.expr | substitute)}]}' "$dashboard" |
    while read -r panel; do
      echo
      echo "## $(jq -r '.title + " (" + .type + ")"' <<<"$panel")"
      jq -c '.targets[]' <<<"$panel" | while read -r target; do
        expr=$(jq -r .expr <<<"$target")
        echo "  query: $expr"
        if [[ $expr == *"time()"* ]]; then values=false; else values=true; fi
        # No -f: Prometheus answers a bad query with 400 and the error in JSON.
        curl -sS "$prom/api/v1/query" --data-urlencode "query=$(jq -r .query <<<"$target")" |
          jq -r --argjson values "$values" '
            if .status != "success" then "    error: \(.error)" else
            (.data.result | length) as $n | "    \($n) series",
            (.data.result | sort_by(.metric.instance)[] |
              "    \(.metric | del(.__name__, .job) | to_entries | map("\(.key)=\(.value)") | join(" ") | if . == "" then "{}" else . end)" +
              (if $values then " = \(.value[1])" else "" end))
            end'
      done
    done
} >"$out/dashboard.txt"

# One row per host: tlschecker's status next to the alerts that fired for it.
{
  echo "# Stack results: ${ref:-working tree}"
  echo
  echo "tlschecker exit code: $status"
  echo
  echo "| Host | tlschecker status | Findings | Firing alerts |"
  echo "|---|---|---|---|"
  firing=$(curl -fsS "$prom/api/v1/alerts" | jq -c '[.data.alerts[] | select(.state == "firing")]')
  jq -r '.results[] | [.target, (.status.verdict // ("not checked: " + .error.kind)),
      ((.status.findings // []) | map(.code + " (" + .severity + ")") | join(", "))] | @tsv' \
    "$out/tlschecker.json" |
    while IFS=$'\t' read -r host verdict findings; do
      alerts=$(jq -r --arg h "$host" '[.[] | select(.labels.instance == $h) | .labels.alertname] | unique | join(", ")' <<<"$firing")
      echo "| $host | $verdict | ${findings:--} | ${alerts:--} |"
    done
  echo
  echo "Alerts without an instance: $(jq -r '[.[] | select(.labels.instance == null) | .labels.alertname] | unique | join(", ") | if . == "" then "none" else . end' <<<"$firing")"
} >"$out/summary.md"

cat "$out/summary.md"
if [ -n "$keep" ]; then
  echo
  echo "Stack left running: Grafana $grafana, Prometheus $prom. Stop it with: docker compose -f example/stack/compose.yml down -v"
fi
