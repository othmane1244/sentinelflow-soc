#!/bin/bash
# Soumet les 3 jobs PyFlink au JobManager.
#
#   submit.sh           soumission unique (service flink-submit). Idempotent : un job déjà
#                       actif (même nom) n'est pas resoumis.
#   submit.sh --watch   surveillance (service flink-watchdog) : toutes les WATCH_INTERVAL s,
#                       un job absent est resoumis DEPUIS SON DERNIER CHECKPOINT.
#
# Pourquoi : sans haute disponibilité (ZooKeeper / Kubernetes), un redémarrage du
# JobManager efface la liste des jobs. Les checkpoints, eux, restent dans le volume
# partagé (RETAIN_ON_CANCELLATION). On garde l'identifiant de chaque job soumis dans
# ce même volume : on sait ainsi retrouver son dernier checkpoint et reprendre l'état
# (motifs CEP en cours, fenêtres, déduplication) et les offsets Kafka.
set -uo pipefail

JM="${FLINK_JOBMANAGER:-flink-jobmanager:8081}"
JOBS_DIR=/opt/cyberstream/flink-jobs
CKPT_DIR="${CHECKPOINT_DIR:-/opt/flink/checkpoints}"
IDS_DIR="$CKPT_DIR/.job-ids"
WATCH=""
[ "${1:-}" = "--watch" ] && WATCH=1
mkdir -p "$IDS_DIR"

JOBS=(
  "cyberstream-1-normalize job_normalize.py"
  "cyberstream-2-detect    job_detect.py"
  "cyberstream-3-cep       job_cep.py"
)

log() { echo "$(date -u +%FT%TZ) $*"; }

wait_jm() {
  until curl -sf "http://${JM}/overview" > /dev/null; do sleep 2; done
  until [ "$(curl -sf "http://${JM}/overview" | sed -n 's/.*"slots-total":\([0-9]*\).*/\1/p')" -gt 0 ] 2>/dev/null; do
    sleep 2
  done
}

# Identifiant du job actif portant ce nom (vide si aucun)
active_id() {
  curl -sf "http://${JM}/jobs/overview" | python3 -c '
import json, sys
active = {"RUNNING", "CREATED", "RESTARTING", "INITIALIZING", "RECONCILING", "FAILING", "CANCELLING"}
for j in json.load(sys.stdin).get("jobs", []):
    if j["name"] == sys.argv[1] and j["state"] in active:
        print(j["jid"])
        break
' "$1"
}

remember() {  # $1 = nom, $2 = identifiant : ajouté s'il est nouveau ; 5 derniers gardés
  local f="$IDS_DIR/$1"
  grep -qx "$2" "$f" 2>/dev/null && return
  echo "$2" >> "$f"
  tail -5 "$f" > "$f.tmp" && mv "$f.tmp" "$f"
}

# Dernier checkpoint complet parmi les exécutions connues de ce job : _metadata NON VIDE
# et pas marqué illisible. Un arrêt brutal de la machine pendant l'écriture d'un checkpoint
# laisse un _metadata de 0 octet (constaté le 6 décembre) : la reprise échouait alors en
# boucle (EOFException). On remonte au checkpoint précédent, de cette exécution
# (state.checkpoints.num-retained: 3) ou de la précédente.
latest_checkpoint() {
  local f="$IDS_DIR/$1" id chk
  [ -f "$f" ] || return 0
  for id in $(tac "$f"); do
    for chk in $(ls -d "$CKPT_DIR/$id"/chk-* 2>/dev/null | sort -t- -k2 -nr); do
      if [ -s "$chk/_metadata" ] && [ ! -e "$chk/.invalid" ]; then
        echo "$chk"
        return 0
      fi
    done
  done
}

submit() {
  local name="$1" file="$2" id chk out
  id=$(active_id "$name")
  if [ -n "$id" ]; then
    remember "$name" "$id"
    [ -z "$WATCH" ] && log "Job $name déjà actif ($id), ignoré."
    return 0
  fi
  local args=(-m "$JM" -d -py "$JOBS_DIR/$file" -pyfs "$JOBS_DIR/cs_flink.py")
  while true; do
    chk=$(latest_checkpoint "$name")
    if [ -n "$chk" ]; then
      log "Reprise de $name depuis $chk"
      out=$(/opt/flink/bin/flink run "${args[@]}" -s "$chk" --allowNonRestoredState 2>&1)
    else
      log "Soumission de $name (parallélisme ${FLINK_PARALLELISM:-2}), sans état antérieur"
      out=$(/opt/flink/bin/flink run "${args[@]}" 2>&1)
    fi
    id=$(echo "$out" | sed -n 's/.*JobID \([0-9a-f]\{32\}\).*/\1/p' | tail -1)
    [ -n "$id" ] && break
    # Checkpoint tronqué ou corrompu : on le marque et on essaie le précédent, au lieu de
    # resoumettre indéfiniment depuis le même fichier illisible.
    if [ -n "$chk" ] && echo "$out" | grep -qE "EOFException|Could not restore|Unexpected end of"; then
      log "Checkpoint $chk illisible : écarté, reprise depuis le précédent"
      touch "$chk/.invalid"
      continue
    fi
    log "ÉCHEC de la soumission de $name :"
    echo "$out" | grep -E "Caused by|Exception|Error" | grep -vE "^[[:space:]]+at " | tail -8
    return 1
  done
  remember "$name" "$id"
  log "Job $name soumis : $id"
}

submit_all() {
  # Verrou partagé (volume des checkpoints) : flink-submit et flink-watchdog démarrent
  # ensemble après une recréation du JobManager. Sans lui, les deux voyaient le même
  # job absent et le soumettaient chacun : chaque job tournait deux fois (constaté).
  # Sous le verrou, submit() revérifie qu'aucun job du même nom n'est actif.
  (
    flock -w 600 9 || { log "verrou de soumission indisponible"; exit 1; }
    local spec name file rc=0
    for spec in "${JOBS[@]}"; do
      read -r name file <<< "$spec"
      submit "$name" "$file" || rc=1
    done
    exit $rc
  ) 9> "$IDS_DIR/.submit.lock"
}

log "Attente du JobManager ${JM}..."
wait_jm

if [ -z "$WATCH" ]; then
  submit_all
  rc=$?
  log "Jobs soumis. Interface : http://localhost:8081"
  exit $rc
fi

log "Surveillance des jobs toutes les ${WATCH_INTERVAL:-10} s"
while true; do
  wait_jm
  submit_all
  sleep "${WATCH_INTERVAL:-10}"
done
