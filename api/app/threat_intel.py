"""Enrichissement par la threat intelligence (P2.1).

Sources : fichiers CSV de config/threat-intel/ (montés en lecture seule dans l'API),
relus à chaud quand ils changent. Format, une ligne par indicateur :

    indicateur,type,source,catégorie,confiance
    203.0.113.0/24,cidr,exemple,scanner,medium
    evil.example,domain,exemple,phishing,high

Types : ip, cidr, domain. Confiance : low, medium, high. Lignes vides et « # » ignorées.

scripts/update_threat_intel.py télécharge des listes publiques (FireHOL niveau 1,
abuse.ch Feodo Tracker, URLhaus) dans ce même format. On ne le lance pas
automatiquement : c'est un téléchargement depuis Internet, à décider par l'équipe.

Correspondances :
* IP source de l'alerte (ip exacte ou dans un cidr) ;
* domaines cités dans le chemin HTTP (ex. inclusion distante ?page=http://evil.example/x).
"""
from __future__ import annotations

import csv
import ipaddress
import logging
import os
import re
import time
from pathlib import Path
from typing import Optional

log = logging.getLogger("cyberstream.threat_intel")
CONFIDENCE = {"low": 1, "medium": 2, "high": 3}
_HOST = re.compile(r"(?:https?|ftp)://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.IGNORECASE)


class ThreatIntel:
    def __init__(self, directory: Optional[str] = None, reload_s: float = 60.0) -> None:
        self.dir = Path(directory or os.getenv("THREAT_INTEL_DIR", "/opt/cyberstream/threat-intel"))
        self.reload_s = reload_s
        self.ips: dict[str, dict] = {}
        self.networks: list[tuple[ipaddress._BaseNetwork, dict]] = []
        self.domains: dict[str, dict] = {}
        self._mtimes: dict[str, float] = {}
        self._checked = 0.0
        self.reload(force=True)

    # -- chargement ------------------------------------------------------------
    def _files(self) -> list[Path]:
        return sorted(self.dir.glob("*.csv")) if self.dir.is_dir() else []

    def reload(self, force: bool = False) -> bool:
        self._checked = time.time()
        files = self._files()
        mtimes = {str(f): f.stat().st_mtime for f in files}
        if not force and mtimes == self._mtimes:
            return False
        ips, nets, domains = {}, [], {}
        for path in files:
            with path.open(encoding="utf-8", newline="") as fh:
                for row in csv.reader(line for line in fh if line.strip() and not line.startswith("#")):
                    if len(row) < 2:
                        continue
                    value, kind = row[0].strip().lower(), row[1].strip().lower()
                    entry = {"indicator": value, "source": (row[2] if len(row) > 2 else path.stem).strip(),
                             "category": (row[3] if len(row) > 3 else "malveillant").strip(),
                             "confidence": (row[4] if len(row) > 4 else "medium").strip().lower()}
                    if entry["confidence"] not in CONFIDENCE:
                        entry["confidence"] = "medium"
                    try:
                        if kind == "ip":
                            ips[str(ipaddress.ip_address(value))] = entry
                        elif kind == "cidr":
                            nets.append((ipaddress.ip_network(value, strict=False), entry))
                        elif kind == "domain":
                            domains[value.strip(".")] = entry
                    except ValueError:
                        continue
        self.ips, self.networks, self.domains, self._mtimes = ips, nets, domains, mtimes
        log.info("threat intelligence : %d IP, %d réseaux, %d domaines (%d fichiers)",
                 len(ips), len(nets), len(domains), len(files))
        return True

    def maybe_reload(self) -> None:
        if time.time() - self._checked >= self.reload_s:
            try:
                self.reload()
            except OSError:
                log.exception("relecture de la threat intelligence impossible")

    # -- recherche ---------------------------------------------------------------
    def lookup_ip(self, value: str) -> Optional[dict]:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return None
        hit = self.ips.get(str(addr))
        if hit:
            return hit
        best = None
        for net, entry in self.networks:
            if addr.version == net.version and addr in net:
                if best is None or net.prefixlen > best[0].prefixlen:     # le plus spécifique
                    best = (net, entry)
        return best[1] if best else None

    def lookup_domains(self, text: str) -> list[dict]:
        hits = []
        for host in _HOST.findall(text or ""):
            labels = host.lower().split(".")
            for i in range(len(labels) - 1):                   # sous-domaines compris
                entry = self.domains.get(".".join(labels[i:]))
                if entry:
                    hits.append({**entry, "matched": host.lower()})
                    break
        return hits

    def enrich(self, alert: dict) -> Optional[dict]:
        """Indicateurs liés à l'alerte : {ip: ..., domains: [...]} ou None."""
        self.maybe_reload()
        ip_hit = self.lookup_ip(alert.get("src_ip") or "")
        path = str((alert.get("details") or {}).get("path") or "")
        domain_hits = self.lookup_domains(path) if path else []
        if not ip_hit and not domain_hits:
            return None
        return {"ip": ip_hit, "domains": domain_hits}
