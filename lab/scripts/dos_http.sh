#!/bin/bash
# Inondation HTTP légère -> R6 (> 1 000 requêtes d'une IP en 10 s).
# Volontairement bornée : 5 000 requêtes, 50 connexions simultanées.
source /scripts/common.sh
log "ab : 5000 requêtes sur ${DVWA}/login.php"
ab -n 5000 -c 50 -s 5 "$DVWA/login.php" | grep -E "Requests per second|Complete requests|Failed"
log "terminé"
