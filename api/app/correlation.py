"""Corrélation au-delà de l'IP source (P1.2) : campagnes multi-sources et kill chain.

Un incident regroupe les alertes d'UNE IP source. Plusieurs attaques réelles ne se
voient pas ainsi :

* force brute distribuée : 10 IP font chacune 5 essais sur le compte « admin ». Aucune
  ne dépasse le seuil de R1 (20 échecs), mais le compte est bel et bien attaqué ;
* DDoS ou scan réparti : beaucoup d'IP, une même cible ;
* bourrage d'identifiants : un même compte visé depuis plusieurs IP.

Une **campagne** réunit les alertes qui partagent une cible et une famille d'attaque
(clé « asset ») ou un compte visé (clé « account ») quand au moins CAMPAIGN_MIN_SOURCES
IP sources distinctes y contribuent en CAMPAIGN_WINDOW_MS. Sa gravité est celle de la
pire alerte, relevée d'un niveau.

Les échecs SSH isolés, en dessous du seuil de R1, n'émettent pas d'alerte. Pour voir la
force brute distribuée, le job CEP émet donc aussi une alerte « low » de type
AuthFailures (règle R1b) dès 5 échecs par IP en 60 s. Elle n'est pas affichée seule : elle sert
d'entrée à la corrélation par compte.

Kill chain : chaque incident garde l'ordre des tactiques MITRE atteintes (découverte,
accès aux identifiants, accès initial, impact...). Un incident qui progresse de la
reconnaissance à l'accès est signalé « progression ».
"""
from __future__ import annotations

import hashlib
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Optional

from cyberstream_common.severity import bump, max_severity, rank

CAMPAIGN_WINDOW_MS = 10 * 60 * 1000
CAMPAIGN_MIN_SOURCES = 3
MAX_CAMPAIGNS = 500
MAX_TRACKED_KEYS = 20_000

FAMILY = {
    "BruteForce": "credential", "AccountCompromise": "credential", "AuthFailures": "credential",
    "PortScan": "recon", "DoS": "dos", "DDoS": "dos", "WebAttack": "web", "ScanThenExploit": "web",
    "Bot": "bot", "Anomaly": "anomaly",
}

# Ordre de la kill chain (simplifiée, d'après les tactiques MITRE ATT&CK)
STAGE = {
    "PortScan": (1, "Reconnaissance"),
    "AuthFailures": (2, "Accès aux identifiants"), "BruteForce": (2, "Accès aux identifiants"),
    "WebAttack": (3, "Accès initial"), "ScanThenExploit": (3, "Accès initial"),
    "AccountCompromise": (3, "Accès initial"),
    "Bot": (4, "Commande et contrôle"),
    "DoS": (5, "Impact"), "DDoS": (5, "Impact"),
}


def stage_of(alert_type: str) -> Optional[tuple[int, str]]:
    return STAGE.get(alert_type)


@dataclass
class Campaign:
    id: str
    kind: str              # asset | account
    target: str            # IP visée, ou compte@IP
    family: str
    first_seen_ms: int
    last_seen_ms: int
    severity: str = "low"
    src_ips: set = field(default_factory=set)
    incident_ids: set = field(default_factory=set)
    types: dict = field(default_factory=dict)
    alerts: int = 0

    def to_dict(self) -> dict:
        return {
            "id": self.id, "kind": self.kind, "target": self.target, "family": self.family,
            "first_seen_ms": self.first_seen_ms, "last_seen_ms": self.last_seen_ms,
            "severity": self.severity, "sources": len(self.src_ips), "src_ips": sorted(self.src_ips)[:50],
            "incidents": sorted(self.incident_ids)[:50], "types": self.types, "alerts": self.alerts,
        }


@dataclass
class _Tracker:
    """Contributions récentes à une clé, avant qu'elle ne devienne une campagne."""
    first_ms: int
    last_ms: int
    sources: dict = field(default_factory=dict)      # src_ip -> dernier instant
    incidents: set = field(default_factory=set)
    worst: str = "low"
    types: dict = field(default_factory=dict)
    alerts: int = 0
    campaign_id: Optional[str] = None


class Correlator:
    def __init__(self) -> None:
        self.trackers: "OrderedDict[tuple, _Tracker]" = OrderedDict()
        self.campaigns: "OrderedDict[str, Campaign]" = OrderedDict()

    @staticmethod
    def keys(alert: dict) -> list[tuple[str, str, str]]:
        family = FAMILY.get(alert.get("type") or "", "other")
        dst = alert.get("dst_ip") or ""
        out = []
        if dst and family not in ("anomaly", "other"):
            out.append(("asset", dst, family))
        user = (alert.get("details") or {}).get("user")
        if user and family == "credential":
            out.append(("account", f"{user}@{dst}", family))
        return out

    def observe(self, alert: dict, incident_id: str) -> list[Campaign]:
        """Enregistre une alerte (déjà rattachée à son incident). Renvoie les campagnes
        créées ou modifiées par cette alerte."""
        ts = int(alert.get("ts_ms") or 0)
        src = alert.get("src_ip") or "?"
        severity = alert.get("severity") or "low"
        touched = []
        for key in self.keys(alert):
            tr = self.trackers.get(key)
            if tr is None or ts - tr.last_ms > CAMPAIGN_WINDOW_MS:
                tr = _Tracker(first_ms=ts, last_ms=ts)
                self.trackers[key] = tr
            self.trackers.move_to_end(key)
            tr.last_ms = max(tr.last_ms, ts)
            tr.first_ms = min(tr.first_ms, ts)
            tr.sources[src] = ts
            # sources encore actives dans la fenêtre
            tr.sources = {ip: t for ip, t in tr.sources.items() if tr.last_ms - t <= CAMPAIGN_WINDOW_MS}
            tr.incidents.add(incident_id)
            tr.worst = max_severity(tr.worst, severity)
            tr.types[alert.get("type")] = tr.types.get(alert.get("type"), 0) + 1
            tr.alerts += 1
            if tr.campaign_id is None and len(tr.sources) >= CAMPAIGN_MIN_SOURCES:
                kind, target, family = key
                cid = hashlib.sha1(f"{kind}|{target}|{family}|{tr.first_ms}".encode()).hexdigest()[:12]
                tr.campaign_id = cid
                self.campaigns[cid] = Campaign(id=cid, kind=kind, target=target, family=family,
                                               first_seen_ms=tr.first_ms, last_seen_ms=tr.last_ms)
            if tr.campaign_id is not None:
                c = self.campaigns.get(tr.campaign_id)
                if c is not None:
                    c.src_ips |= set(tr.sources)
                    c.incident_ids |= tr.incidents
                    c.first_seen_ms, c.last_seen_ms = min(c.first_seen_ms, tr.first_ms), max(c.last_seen_ms, ts)
                    c.types = dict(tr.types)
                    c.alerts = tr.alerts
                    c.severity = bump(tr.worst)
                    self.campaigns.move_to_end(c.id)
                    touched.append(c)
        self._prune()
        return touched

    def campaigns_of(self, incident_id: str) -> list[str]:
        return [c.id for c in self.campaigns.values() if incident_id in c.incident_ids]

    def listing(self, limit: int = 100) -> list[dict]:
        items = sorted(self.campaigns.values(), key=lambda c: (-rank(c.severity), -c.last_seen_ms))
        return [c.to_dict() for c in items[:limit]]

    def _prune(self) -> None:
        while len(self.trackers) > MAX_TRACKED_KEYS:
            self.trackers.popitem(last=False)
        while len(self.campaigns) > MAX_CAMPAIGNS:
            self.campaigns.popitem(last=False)
