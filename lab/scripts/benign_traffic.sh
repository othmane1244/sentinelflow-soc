#!/bin/bash
# Trafic légitime continu (« employé ») : navigation DVWA et connexions SSH réussies.
# Il sert aussi à faire avancer les watermarks de Flink quand l'attaquant se tait.
source /scripts/common.sh
sleep 20  # laisser la cible et DVWA démarrer
PAGES=(index.php about.php instructions.php vulnerabilities/sqli/ vulnerabilities/xss_r/ security.php)
n=0
while true; do
  if (( n % 30 == 0 )); then dvwa_login; fi
  page=${PAGES[$((RANDOM % ${#PAGES[@]}))]}
  curl -s -o /dev/null -b "$COOKIES" "$DVWA/$page"
  if (( n % 60 == 0 )); then
    sshpass -p "${LAB_SSH_PASSWORD:-sunshine}" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o ConnectTimeout=5 "admin@${SSH_TARGET}" true 2> /dev/null || true
  fi
  n=$((n + 1))
  sleep "$(awk -v r="$RANDOM" 'BEGIN { printf "%.1f", 0.5 + (r % 20) / 10 }')"
done
