"""Met à jour la threat intelligence (P2.1) depuis des listes publiques.

    python scripts/update_threat_intel.py            # écrit config/threat-intel/*.csv
    python scripts/update_threat_intel.py --dry-run  # compte seulement

Télécharge depuis Internet : à lancer explicitement, jamais au démarrage de la stack.
L'API relit les fichiers à chaud (au plus une fois par minute), sans redémarrage.

Sources (gratuites, sans clé) :
* FireHOL niveau 1 : réseaux à bloquer sans faux positif attendu (cidr, confiance haute) ;
* abuse.ch Feodo Tracker : serveurs de commande de botnets bancaires (ip, haute) ;
* abuse.ch URLhaus : domaines distribuant des logiciels malveillants (domain, moyenne).
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "config" / "threat-intel"
MAX_BYTES = 20 * 1024 * 1024
FEEDS = [
    ("firehol-level1", "https://iplists.firehol.org/files/firehol_level1.netset", "cidr", "blocklist", "high"),
    ("feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "ip", "c2-botnet", "high"),
    ("urlhaus", "https://urlhaus.abuse.ch/downloads/hostfile/", "domain", "malware-distribution", "medium"),
]
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
# jamais inscrits : réseaux privés et réservés (ils désigneraient le labo ou le SOC lui-même)
_RESERVED = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                               "0.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/3")]


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "cyberstream-threat-intel/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read(MAX_BYTES).decode("utf-8", errors="replace")


def parse(text: str, kind: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if kind == "domain":
            value = line.split()[-1].lower()          # format hosts : « 127.0.0.1 domaine »
            if _DOMAIN.match(value) and value != "localhost":
                out.append(value)
            continue
        try:
            net = ipaddress.ip_network(line.split()[0], strict=False)
        except ValueError:
            continue
        if any(net.version == r.version and net.subnet_of(r) for r in _RESERVED):
            continue
        out.append(str(net.network_address) if kind == "ip" else str(net))
    return sorted(set(out))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    failures = 0
    for name, url, kind, category, confidence in FEEDS:
        try:
            values = parse(fetch(url), kind)
        except OSError as exc:
            print(f"{name} : échec du téléchargement ({exc}) ; fichier précédent conservé", file=sys.stderr)
            failures += 1
            continue
        print(f"{name} : {len(values)} indicateurs ({kind})")
        if args.dry_run or not values:
            continue
        target = OUT / f"{name}.csv"
        tmp = target.with_suffix(".tmp")
        tmp.write_text(f"# {url}\n" + "".join(f"{v},{kind},{name},{category},{confidence}\n" for v in values),
                       encoding="utf-8")
        tmp.replace(target)                          # écriture atomique : l'API ne lit jamais un demi-fichier
    return 1 if failures == len(FEEDS) else 0


if __name__ == "__main__":
    raise SystemExit(main())
