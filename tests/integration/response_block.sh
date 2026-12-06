#!/bin/bash
# P2.4 — réponse semi-automatique de bout en bout, sur le labo réel.
#
#   bash tests/integration/response_block.sh
#
# 1. 25 échecs SSH de l'attaquant du labo (172.30.0.66) vers ssh-target -> incident R1 ;
# 2. l'action « bloquer 172.30.0.66 sur 172.30.0.10 » est PROPOSÉE (rien ne s'exécute) ;
# 3. le compte lecteur ne peut pas l'approuver (403) ;
# 4. l'analyste approuve -> responder -> pare-feu side-car -> « executed » ;
#    l'attaquant ne joint plus le port 22, le poste bénin (témoin) le joint toujours ;
# 5. l'analyste lève le blocage -> « revoked » -> l'attaquant joint de nouveau le port 22 ;
# 6. un événement forgé sans le secret, injecté dans Kafka, n'a aucun effet.
# Rapport : reports/tests/response_block.json
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
API=http://localhost:8000
ATTACKER=172.30.0.66
ASSET=172.30.0.10
OUT=reports/tests/response_block.json
mkdir -p reports/tests
# identifiants lus dans .env, jamais affichés
eval "$(grep -E '^SOC_(ANALYST|VIEWER)_(USER|PASSWORD)=' .env)"

log() { echo "$(date +%T) $*"; }
json() { python -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
token() {
  curl -sf -X POST "$API/api/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$1\",\"password\":\"$2\"}" | json 'd["token"]'
}
reach() {  # $1 = service source -> "open" | "blocked"
  docker compose exec -T "$1" python3 -c "
import socket
s = socket.socket(); s.settimeout(3)
try:
    s.connect(('$ASSET', 22)); print('open')
except OSError:
    print('blocked')
"
}
action_state() {  # statut de l'action sur l'actif
  curl -sf "$API/api/incidents/$INC/explain" -H "Authorization: Bearer $AT" |
    json "next((a['status']+' '+a['action_id']) for a in d['actions'] if a['asset']=='$ASSET')"
}
wait_status() {  # $1 = statut attendu
  for _ in $(seq 1 40); do
    st=$(action_state | cut -d' ' -f1)
    [ "$st" = "$1" ] && { echo "$st"; return 0; }
    sleep 1
  done
  echo "$st"; return 1
}
decide() {  # $1 = jeton, $2 = décision -> code HTTP
  curl -s -o /dev/null -w '%{http_code}' -X POST "$API/api/incidents/$INC/actions/$AID" \
    -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
    -d "{\"decision\":\"$2\",\"note\":\"test P2.4\",\"ttl_s\":600}"
}

AT=$(token "$SOC_ANALYST_USER" "$SOC_ANALYST_PASSWORD")
VT=$(token "$SOC_VIEWER_USER" "$SOC_VIEWER_PASSWORD")
[ -n "$AT" ] && [ -n "$VT" ] || { echo "connexion impossible"; exit 1; }

log "1. 25 échecs SSH de $ATTACKER"
docker compose run --rm -T --no-deps --entrypoint python api -c "
import asyncio, json
from datetime import datetime, timezone
from aiokafka import AIOKafkaProducer
async def main():
    p = AIOKafkaProducer(bootstrap_servers='kafka:9092', acks='all'); await p.start()
    for k in range(25):
        now = datetime.now(timezone.utc)
        line = now.strftime('%Y-%m-%dT%H:%M:%S.%f+00:00') + f' ssh-target sshd[4242]: Failed password for root from $ATTACKER port {51000+k} ssh2'
        iso = now.strftime('%Y-%m-%dT%H:%M:%S.') + f'{now.microsecond//1000:03d}Z'
        await p.send('raw-ssh', json.dumps({'@timestamp': iso, 'message': line, 'fields': {'topic': 'raw-ssh', 'dst_ip': '$ASSET', 'dst_port': 22}}).encode(), key=b'$ATTACKER')
    await p.stop()
asyncio.run(main())
" 2>/dev/null

INC=""
for _ in $(seq 1 30); do
  INC=$(curl -sf "$API/api/incidents?ip=$ATTACKER&closed=false" -H "Authorization: Bearer $AT" |
    json "next((i['id'] for i in d if 'BruteForce' in i['types'] and '$ASSET' in i['dst_ips']), '')")
  [ -n "$INC" ] && break
  sleep 1
done
[ -n "$INC" ] || { echo "aucun incident BruteForce pour $ATTACKER"; exit 1; }
read -r ST0 AID <<< "$(action_state)"
log "   incident $INC, action $AID : $ST0"

BEFORE_ATT=$(reach attacker); BEFORE_BEN=$(reach benign)
log "2. avant : attaquant $BEFORE_ATT, témoin $BEFORE_BEN"

VIEWER_CODE=$(decide "$VT" approve)
log "3. approbation par le lecteur : HTTP $VIEWER_CODE"

T0=$(date +%s.%N)
APPROVE_CODE=$(decide "$AT" approve)
EXEC=$(wait_status executed); T1=$(date +%s.%N)
DURING_ATT=$(reach attacker); DURING_BEN=$(reach benign)
log "4. approbation analyste HTTP $APPROVE_CODE -> $EXEC en $(python -c "print(round($T1-$T0,1))") s ; attaquant $DURING_ATT, témoin $DURING_BEN"

REVOKE_CODE=$(decide "$AT" revoke)
REV=$(wait_status revoked)
AFTER_ATT=$(reach attacker)
log "5. levée HTTP $REVOKE_CODE -> $REV ; attaquant $AFTER_ATT"

log "6. événement forgé (signature invalide) injecté dans response-actions"
docker compose run --rm -T --no-deps --entrypoint python api -c "
import asyncio, json
from aiokafka import AIOKafkaProducer
async def main():
    p = AIOKafkaProducer(bootstrap_servers='kafka:9092', acks='all'); await p.start()
    ev = {'kind': 'decision', 'decision': 'approve', 'action_id': 'f0f0f0f0f0f0', 'incident_id': '$INC',
          'action': 'block_ip', 'target': '172.30.0.20', 'asset': '$ASSET', 'ttl_s': 600, 'by': 'intrus',
          'at_ms': 0, 'sig': '0' * 64}
    await p.send_and_wait('response-actions', json.dumps(ev).encode(), key=b'f0f0f0f0f0f0'); await p.stop()
asyncio.run(main())
" 2>/dev/null
sleep 5
FORGED_BEN=$(reach benign)
UNSIGNED=$(curl -s "$API/api/health" | json 'd["unsigned_actions_ignored"]')
RESP_LOG=$(docker compose logs --since 30s responder 2>&1 | grep -c "signature invalide")
log "   témoin $FORGED_BEN, ignorés par l'API : $UNSIGNED, par le responder : $RESP_LOG"

python - "$OUT" <<EOF
import json, sys
r = {
  "incident": "$INC", "action_id": "$AID", "initial_status": "$ST0",
  "before": {"attacker": "$BEFORE_ATT", "control": "$BEFORE_BEN"},
  "viewer_approve_http": int("$VIEWER_CODE"),
  "approve_http": int("$APPROVE_CODE"), "executed_status": "$EXEC",
  "approve_to_executed_s": round($T1 - $T0, 2),
  "during": {"attacker": "$DURING_ATT", "control": "$DURING_BEN"},
  "revoke_http": int("$REVOKE_CODE"), "revoked_status": "$REV", "after": {"attacker": "$AFTER_ATT"},
  "forged_event": {"control_after": "$FORGED_BEN", "api_unsigned_ignored": int("$UNSIGNED"),
                   "responder_rejections": int("$RESP_LOG")},
}
checks = {
  "proposée sans exécution": r["initial_status"] == "proposed" and r["before"]["attacker"] == "open",
  "lecteur refusé (403)": r["viewer_approve_http"] == 403,
  "approbation -> exécutée": r["approve_http"] == 200 and r["executed_status"] == "executed",
  "attaquant coupé": r["during"]["attacker"] == "blocked",
  "témoin non affecté": r["during"]["control"] == "open",
  "levée -> accès rétabli": r["revoked_status"] == "revoked" and r["after"]["attacker"] == "open",
  "événement forgé sans effet": r["forged_event"]["control_after"] == "open"
                                and r["forged_event"]["api_unsigned_ignored"] >= 1,
}
r["checks"] = checks
r["ok"] = all(checks.values())
open(sys.argv[1], "w", encoding="utf-8").write(json.dumps(r, indent=2, ensure_ascii=False))
for k, v in checks.items():
    print(("OK   " if v else "ÉCHEC"), k)
sys.exit(0 if r["ok"] else 1)
EOF
