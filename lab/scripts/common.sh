#!/bin/bash
# Fonctions partagées des scripts d'attaque (à sourcer).
SSH_TARGET="${SSH_TARGET:-ssh-target}"
DVWA="${DVWA:-http://dvwa}"
COOKIES=/tmp/dvwa.cookies

log() { echo "[$(date -u +%H:%M:%S)] $*"; }

dvwa_token() {
  curl -s -c "$COOKIES" -b "$COOKIES" "$1" | grep -oP "user_token' value='\K[0-9a-f]+" | head -n1
}

# Crée la base DVWA (première fois), se connecte et règle la sécurité sur « low ».
dvwa_login() {
  rm -f "$COOKIES"
  local token
  token=$(dvwa_token "$DVWA/setup.php")
  curl -s -c "$COOKIES" -b "$COOKIES" -o /dev/null \
    --data "create_db=Create+%2F+Reset+Database&user_token=${token}" "$DVWA/setup.php"
  token=$(dvwa_token "$DVWA/login.php")
  curl -s -c "$COOKIES" -b "$COOKIES" -o /dev/null \
    --data "username=admin&password=password&Login=Login&user_token=${token}" "$DVWA/login.php"
  token=$(dvwa_token "$DVWA/security.php")
  curl -s -c "$COOKIES" -b "$COOKIES" -o /dev/null \
    --data "security=low&seclev_submit=Submit&user_token=${token}" "$DVWA/security.php"
}

dvwa_session() {
  awk '$6 == "PHPSESSID" { print $7 }' "$COOKIES" | tail -n1
}
