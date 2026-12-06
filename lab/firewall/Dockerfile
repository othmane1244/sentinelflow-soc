# Pare-feu side-car du labo (P2.4) : partage l'espace réseau d'une cible
# (network_mode: service:<cible>) et y applique la liste de blocage du responder.
FROM alpine:3.20
RUN apk add --no-cache iptables iptables-legacy jq
COPY agent.sh /agent.sh
RUN chmod +x /agent.sh
ENTRYPOINT ["/agent.sh"]
