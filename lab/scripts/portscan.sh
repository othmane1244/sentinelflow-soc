#!/bin/bash
# Test T3 : scan de ports -> R3 (>= 50 ports distincts en 30 s).
source /scripts/common.sh
log "nmap SYN sur les ports 1-1000 de ${SSH_TARGET} et dvwa"
nmap -sS -T4 -p 1-1000 --max-retries 1 "$SSH_TARGET" dvwa
log "terminé"
