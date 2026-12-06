#!/bin/sh
# Applique /blocklist/blocklist.json à l'actif $ASSET_IP : une règle DROP par IP bloquée,
# dans une chaîne dédiée CS_BLOCK (les autres règles ne sont pas touchées), puis confirme
# dans /blocklist/applied-$ASSET_IP.json (version appliquée + IP bloquées).
set -u
: "${ASSET_IP:?ASSET_IP manquant}"
LIST=/blocklist/blocklist.json
OUT="/blocklist/applied-${ASSET_IP}.json"
CHAIN=CS_BLOCK

# Moteur iptables disponible dans le noyau (nftables ou legacy)
IPT=iptables
$IPT -L -n >/dev/null 2>&1 || IPT=iptables-legacy
$IPT -L -n >/dev/null 2>&1 || { echo "iptables inutilisable (NET_ADMIN ?)"; exit 1; }
$IPT -N "$CHAIN" 2>/dev/null
$IPT -C INPUT -j "$CHAIN" 2>/dev/null || $IPT -I INPUT 1 -j "$CHAIN"
echo "pare-feu de $ASSET_IP prêt ($IPT)"

last=""
while true; do
  now=$(date +%s)
  if [ -f "$LIST" ]; then
    version=$(jq -r '.version // 0' "$LIST" 2>/dev/null || echo 0)
    ips=$(jq -r --arg a "$ASSET_IP" --argjson now "$now" \
          '[.entries[]? | select(.asset == $a and .until > $now) | .ip] | unique | .[]' "$LIST" 2>/dev/null)
  else
    version=0
    ips=""
  fi
  state="$version|$ips"
  if [ "$state" != "$last" ]; then
    $IPT -F "$CHAIN"
    for ip in $ips; do
      $IPT -A "$CHAIN" -s "$ip" -j DROP && echo "$(date -u +%T) DROP $ip"
    done
    last="$state"
  fi
  applied=$($IPT -S "$CHAIN" | awk '$1 == "-A" && $NF == "DROP" { sub("/32", "", $4); print $4 }' \
            | jq -R . | jq -sc .)
  printf '{"version": %s, "ips": %s, "at": %s}\n' "$version" "$applied" "$now" > "$OUT.tmp" && mv "$OUT.tmp" "$OUT"
  sleep 1
done
