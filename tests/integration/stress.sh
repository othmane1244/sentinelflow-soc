#!/usr/bin/env bash
# Stress test : paliers de débit croissants puis panne du TaskManager sous charge (T7).
#   bash tests/integration/stress.sh            (depuis la racine du dépôt, sur l'hôte)
# Preuves : reports/tests/load_*.json, reports/tests/docker_stats_*.txt, reports/tests/failover.log
set -uo pipefail
export MSYS_NO_PATHCONV=1
OUT=reports/tests
mkdir -p "$OUT"
RATES="${RATES:-1000 2000 4000 8000}"
DURATION="${DURATION:-60}"

run_load() {  # $1 = débit, $2 = étiquette, $3.. = options
  local rate=$1 label=$2; shift 2
  docker compose --profile tests run --rm -T tester \
    python tests/integration/load_test.py --rate "$rate" --duration "$DURATION" --label "$label" "$@"
}

snapshot() {  # mémoire / CPU des conteneurs pendant la charge
  sleep "$1"
  docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}' > "$OUT/docker_stats_$2.txt"
}

[ -n "${ONLY_FAILOVER:-}" ] && RATES=""
for rate in $RATES; do
  echo "=== palier ${rate} msg/s ==="
  snapshot $((DURATION / 2)) "${rate}eps" &
  run_load "$rate" "${rate}eps" | tee "$OUT/load_${rate}eps.log"
  wait
  curl -s http://localhost:8081/jobs/overview > "$OUT/flink_jobs_after_${rate}eps.json"
  sleep 20   # laisse le pipeline se vider avant le palier suivant
done

echo "=== panne du TaskManager sous charge (1000 msg/s, 120 s) ==="
DURATION=120
{
  sleep 40
  echo "$(date -u +%T) docker kill flink-taskmanager"
  docker compose kill flink-taskmanager
  sleep 5
  # « start » relance LE MÊME conteneur ; « up -d » le recréerait (et le JobManager avec lui
  # si son image a changé), ce qui ne teste plus la panne d'un TaskManager seul.
  echo "$(date -u +%T) docker compose start flink-taskmanager"
  docker compose start flink-taskmanager
  for i in $(seq 1 90); do
    sleep 2
    states=$(curl -s http://localhost:8081/jobs/overview | python -c "
import sys, json
jobs = [j for j in json.load(sys.stdin)['jobs'] if j['state'] not in ('CANCELED', 'FINISHED')]
print(' '.join(j['name'] + ':' + j['state'] + '(' + str(j['tasks'].get('running', 0)) + '/' + str(j['tasks']['total']) + ')' for j in jobs))")
    echo "$(date -u +%T) $states"
    case "$states" in *RESTARTING*|*CREATED*|*INITIALIZING*|*FAILING*|*"(0/"*) seen_failure=1 ;; esac
    [ -z "${seen_failure:-}" ] && continue   # le JobManager n'a pas encore vu la panne
    python -c "
import sys, json, urllib.request
jobs = [j for j in json.load(urllib.request.urlopen('http://localhost:8081/jobs/overview'))['jobs'] if j['state'] == 'RUNNING']
sys.exit(0 if len(jobs) == 3 and all(j['tasks']['running'] == j['tasks']['total'] for j in jobs) else 1)" && break
  done
  echo "$(date -u +%T) tous les jobs RUNNING"
} > "$OUT/failover.log" 2>&1 &
run_load 1000 failover --drain 180 | tee "$OUT/load_failover.log"
wait
cat "$OUT/failover.log"
curl -s http://localhost:8081/jobs/overview > "$OUT/flink_jobs_after_failover.json"
