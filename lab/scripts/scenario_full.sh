#!/bin/bash
# Scénario de démonstration : reconnaissance, exploitation web, force brute.
# Test T3 (R4) : un scan suivi d'une attaque web de la même IP en moins de 10 min.
source /scripts/common.sh
log "=== 1/4 Scan de ports ==="
bash /scripts/portscan.sh
sleep 10
log "=== 2/4 Injection SQL ==="
bash /scripts/sqli.sh
sleep 5
log "=== 3/4 XSS ==="
bash /scripts/xss.sh
sleep 5
log "=== 4/4 Force brute SSH ==="
bash /scripts/bruteforce_ssh.sh
log "Scénario terminé : voir la console SOC sur http://localhost:3000"
