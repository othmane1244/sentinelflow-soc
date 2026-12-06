#!/usr/bin/env bash
# P0.4 — récupération après panne, sous charge, pour le TaskManager puis le JobManager.
#
#   bash tests/integration/recovery.sh                  (racine du dépôt, sur l'hôte)
#   TARGETS=jobmanager bash tests/integration/recovery.sh
#
# Pour chaque panne :
#   1. charge de 1 000 msg/s pendant 150 s (load_test.py : pertes, doublons, ordre par IP,
#      doublons dans Elasticsearch) ;
#   2. sonde d'état (state_probe.py) : 22 échecs SSH avant la panne ;
#   3. attente d'un checkpoint du job CEP postérieur à la sonde ;
#   4. docker compose kill puis start du composant ;
#   5. attente des 3 jobs RUNNING (pour le JobManager : resoumis par flink-watchdog
#      depuis leur dernier checkpoint) ;
#   6. succès SSH : R2 doit se déclencher, donc l'état d'avant la panne a été restauré.
# Preuves : reports/tests/recovery_<cible>.log, load_recovery_<cible>.json
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
OUT=reports/tests
TARGETS="${TARGETS:-taskmanager jobmanager}"
FLINK=http://localhost:8081

tester() { docker compose --profile tests run --rm -T tester "$@"; }
now() { date -u +%T; }

cep_jid() {
  curl -s "$FLINK/jobs/overview" | python -c "
import json, sys
print(next((j['jid'] for j in json.load(sys.stdin)['jobs'] if j['name'] == 'cyberstream-3-cep' and j['state'] == 'RUNNING'), ''))"
}

last_checkpoint_ms() {
  curl -s "$FLINK/jobs/$1/checkpoints" | python -c "
import json, sys
c = (json.load(sys.stdin).get('latest') or {}).get('completed') or {}
print(c.get('latest_ack_timestamp', 0))"
}

all_running() {
  curl -s "$FLINK/jobs/overview" | python -c "
import json, sys
jobs = [j for j in json.load(sys.stdin)['jobs'] if j['state'] == 'RUNNING']
names = {j['name'] for j in jobs}
ok = len(names) == 3 and all(j['tasks']['running'] == j['tasks']['total'] for j in jobs)
sys.exit(0 if ok else 1)" 2>/dev/null
}

for target in $TARGETS; do
  log="$OUT/recovery_${target}.log"
  : > "$log"
  echo "=== panne du ${target} sous charge ===" | tee -a "$log"
  tester python tests/integration/load_test.py --rate 1000 --duration 150 --drain 240 --es \
    --label "recovery_${target}" > "$OUT/load_recovery_${target}.log" 2>&1 &
  load_pid=$!
  sleep 15

  echo "$(now) sonde : 22 échecs SSH" | tee -a "$log"
  tester python tests/integration/state_probe.py --phase before 2>&1 | tail -1 | tee -a "$log"
  probe_ms=$(( $(date +%s) * 1000 ))
  jid=$(cep_jid)
  for i in $(seq 1 60); do       # checkpoint toutes les 30 s : on attend celui qui suit la sonde
    [ "$(last_checkpoint_ms "$jid")" -gt "$probe_ms" ] && break
    sleep 2
  done
  echo "$(now) checkpoint CEP postérieur à la sonde : $(last_checkpoint_ms "$jid") ms" | tee -a "$log"

  echo "$(now) docker compose kill flink-${target}" | tee -a "$log"
  t_kill=$(date +%s)
  docker compose kill "flink-${target}" >> "$log" 2>&1
  sleep 5
  echo "$(now) docker compose start flink-${target}" | tee -a "$log"
  docker compose start "flink-${target}" >> "$log" 2>&1
  sleep 10
  for i in $(seq 1 120); do
    all_running && break
    sleep 2
  done
  t_ok=$(date +%s)
  echo "$(now) 3 jobs RUNNING, reprise en $((t_ok - t_kill)) s" | tee -a "$log"
  curl -s "$FLINK/jobs/overview" | python -c "
import json, sys
for j in json.load(sys.stdin)['jobs']:
    if j['state'] == 'RUNNING': print('   ', j['name'], j['jid'])" | tee -a "$log"
  docker compose logs --since "$((t_ok - t_kill + 30))s" flink-watchdog 2>/dev/null | grep -E "Reprise|soumis|ÉCHEC" | tee -a "$log"

  echo "$(now) sonde : succès SSH, R2 attendue" | tee -a "$log"
  tester python tests/integration/state_probe.py --phase after 2>&1 | tail -1 | tee -a "$log"

  wait "$load_pid"
  python - "$OUT/load_recovery_${target}.json" <<'EOF' | tee -a "$log"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
keys = ("produced", "normalized_unique", "loss_pct", "duplicates", "duplicate_alerts_in_kafka",
        "order_violations_per_ip", "ips_on_several_partitions", "es_events_indexed", "drained_at_s")
print(json.dumps({k: d.get(k) for k in keys}, ensure_ascii=False))
EOF
  sleep 20
done
