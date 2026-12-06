"""Regroupement et fusion des alertes en incidents (EF-12 et « fusion des détections »).

* Les alertes d'une même IP source à moins de 5 minutes d'intervalle forment
  un seul incident : un hydra qui déclenche 40 fois R1 n'occupe qu'une ligne
  de la console, avec un compteur.
* Si au moins deux détecteurs différents (classifieur, autoencodeur, cep)
  signalent la même IP, la gravité de l'incident monte d'un niveau.
* Un incident résolu ou classé faux positif n'absorbe plus d'alertes : une
  nouvelle alerte ouvre un nouvel incident.
* Les doublons (même alert_id, possibles après une reprise Flink en
  at-least-once) sont ignorés.
* Statuts persistants : chaque changement est écrit dans le topic Kafka
  « incident-status » avant d'être appliqué. Au redémarrage, l'API relit ce journal
  puis rejoue les alertes ; chaque changement est réappliqué au moment où il avait
  eu lieu (horodatage Kafka des alertes), ce qui reconstruit exactement les mêmes
  incidents, avec les mêmes identifiants (dérivés de l'IP et de la 1re alerte).
"""
from __future__ import annotations

import bisect
import hashlib
import sys
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Optional

from cyberstream_common.mitre import technique_url

from .correlation import stage_of
from cyberstream_common.severity import bump, max_severity, rank

GROUP_WINDOW_MS = 5 * 60 * 1000
STATUSES = ("new", "in_progress", "resolved", "false_positive")
CLOSED = ("resolved", "false_positive")
MAX_INCIDENTS = 2000
MAX_ALERTS_PER_INCIDENT = 50
# Dédoublonnage (rejeu at-least-once après reprise Flink) : les doublons arrivent dans
# l'intervalle de checkpoint, une fenêtre des N derniers identifiants suffit. Un ensemble
# par incident, non borné, faisait monter l'API à 340 Mio / 384 au stress test.
MAX_SEEN_IDS = 100_000


@dataclass
class Incident:
    id: str
    src_ip: str
    first_seen_ms: int
    last_seen_ms: int
    base_severity: str
    severity: str
    type: str
    status: str = "new"
    count: int = 0
    types: dict = field(default_factory=dict)
    detectors: set = field(default_factory=set)
    techniques: dict = field(default_factory=dict)
    dst_ips: set = field(default_factory=set)
    max_score: float = 0.0
    alerts: list = field(default_factory=list)
    updated_at_ms: int = 0
    history: list = field(default_factory=list)      # changements de statut : qui, quand
    stages: dict = field(default_factory=dict)       # kill chain : rang -> tactique atteinte
    campaign_ids: set = field(default_factory=set)   # campagnes multi-sources (correlation.py)
    threat_intel: Optional[dict] = None              # indicateurs connus (threat_intel.py)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "src_ip": self.src_ip,
            "first_seen_ms": self.first_seen_ms,
            "last_seen_ms": self.last_seen_ms,
            "severity": self.severity,
            "base_severity": self.base_severity,
            "fused": len(self.detectors) >= 2,
            "type": self.type,
            "status": self.status,
            "count": self.count,
            "types": self.types,
            "detectors": sorted(self.detectors),
            "mitre": [{"technique": t, "name": n, "url": technique_url(t.split(">")[-1])}
                      for t, n in self.techniques.items() if t],
            "dst_ips": sorted(ip for ip in self.dst_ips if ip),
            "max_score": round(self.max_score, 4),
            "alerts": self.alerts,
            "updated_at_ms": self.updated_at_ms,
            "history": self.history,
            "kill_chain": [self.stages[k] for k in sorted(self.stages)],
            # au moins deux étapes successives atteintes : reconnaissance puis accès, etc.
            "progression": len(self.stages) >= 2,
            "campaigns": sorted(self.campaign_ids),
            "threat_intel": self.threat_intel,
        }


def _intern(value):
    return sys.intern(value) if isinstance(value, str) and len(value) <= 64 else value


def _summary(alert: dict) -> dict:
    """Résumé gardé en mémoire (50 par incident) : les valeurs catégorielles sont
    internées pour ne pas retenir les chaînes décodées de chaque alerte. Pas d'IP source :
    c'est la clé de l'incident (explain_incident la remet)."""
    details = alert.get("details") or {}
    return {
        "alert_id": alert.get("alert_id"),
        "timestamp": alert.get("timestamp"),
        "event_time": alert.get("event_time"),
        "severity": _intern(alert.get("severity")),
        "type": _intern(alert.get("type")),
        "detector": _intern(alert.get("detector")),
        "dst_ip": _intern(alert.get("dst_ip")),
        "score": alert.get("score"),
        "evidence": alert.get("evidence") or [],
        "details": {_intern(k): _intern(v) for k, v in details.items()},
    }


def ti_confidence(intel: Optional[dict]) -> Optional[str]:
    """Confiance la plus haute des indicateurs (IP ou domaines) d'un incident."""
    if not intel:
        return None
    levels = [h.get("confidence") for h in [intel.get("ip") or {}] + list(intel.get("domains") or [])]
    for level in ("high", "medium", "low"):
        if level in levels:
            return level
    return None


def incident_id(src_ip: str, first_alert_id: str) -> str:
    """Identifiant stable : le même après chaque relecture du topic alerts."""
    return hashlib.sha1(f"{src_ip}|{first_alert_id}".encode()).hexdigest()[:12]


class IncidentStore:
    def __init__(self) -> None:
        self.incidents: "OrderedDict[str, Incident]" = OrderedDict()
        self.open_by_ip: dict[str, str] = {}
        self.seen_ids: "OrderedDict[str, None]" = OrderedDict()
        # Journal des statuts relu au démarrage, par incident et trié par instant.
        # Un changement est réappliqué juste avant la première alerte de son IP qui lui
        # est postérieure : c'est lui qui décide si cette alerte rejoint l'incident (ouvert)
        # ou en ouvre un nouveau (fermé). Les partitions Kafka sont relues à des vitesses
        # différentes : une horloge globale appliquerait des statuts trop tôt ou trop tard.
        self.pending_status: dict[str, list[tuple[int, int, dict]]] = {}
        self._seq = 0

    # -- statuts persistants -------------------------------------------------
    def load_status_event(self, event: dict) -> None:
        """Changement de statut relu dans le topic incident-status (avant le rejeu)."""
        self._seq += 1
        queue = self.pending_status.setdefault(str(event.get("incident_id", "")), [])
        bisect.insort(queue, (int(event.get("at_ms") or 0), self._seq, event))

    def apply_pending(self, incident_id: str, until_ms: float = float("inf")) -> int:
        queue = self.pending_status.get(incident_id)
        applied = 0
        while queue and queue[0][0] <= until_ms:
            _, _, event = queue.pop(0)
            if self.set_status(incident_id, event.get("status", ""), by=event.get("by", ""),
                               at_ms=event.get("at_ms"), note=event.get("note", "")):
                applied += 1
        if queue is not None and not queue:
            del self.pending_status[incident_id]
        return applied

    def finish_replay(self) -> tuple[int, int]:
        """Fin du rejeu : applique les changements restants. Renvoie (appliqués, orphelins)."""
        applied = sum(self.apply_pending(i) for i in list(self.pending_status) if i in self.incidents)
        orphans = sum(len(q) for q in self.pending_status.values())
        self.pending_status.clear()
        return applied, orphans

    def ingest(self, alert: dict, kafka_ts_ms: Optional[int] = None,
               intel: Optional[dict] = None) -> tuple[Optional[Incident], bool]:
        """Ajoute une alerte. Renvoie (incident, créé?) ; (None, False) pour un doublon.

        kafka_ts_ms : instant d'écriture de l'alerte dans Kafka, pendant le rejeu du
        démarrage, pour réappliquer les statuts dans le bon ordre.
        intel : correspondances de threat intelligence de l'alerte (ThreatIntel.enrich).
        Une IP source ou un domaine connus avec une confiance haute montent la gravité
        d'un niveau (une seule fois, cumulable avec la fusion des détecteurs)."""
        ip = alert.get("src_ip") or "?"
        ts = alert.get("ts_ms")
        ts = int(time.time() * 1000) if ts is None else int(ts)
        severity = alert.get("severity") or "low"
        detectors = set(str(alert.get("detector") or "unknown").split("+"))
        mitre = alert.get("mitre") or {}

        alert_id = alert.get("alert_id")
        if self.is_duplicate(alert_id):
            return None, False

        incident = self.incidents.get(self.open_by_ip.get(ip, ""))
        if incident is not None and incident.id in self.pending_status and kafka_ts_ms is not None:
            self.apply_pending(incident.id, kafka_ts_ms)
        created = False
        if incident is None or incident.status in CLOSED or ts - incident.last_seen_ms > GROUP_WINDOW_MS:
            incident = Incident(id=incident_id(ip, alert_id or str(ts)), src_ip=ip, first_seen_ms=ts, last_seen_ms=ts,
                                base_severity=severity, severity=severity, type=alert.get("type") or "Unknown")
            self.incidents[incident.id] = incident
            self.open_by_ip[ip] = incident.id
            created = True
            self._prune()

        incident.count += 1
        incident.first_seen_ms = min(incident.first_seen_ms, ts)
        incident.last_seen_ms = max(incident.last_seen_ms, ts)
        incident.types[alert.get("type")] = incident.types.get(alert.get("type"), 0) + 1
        incident.detectors |= detectors
        if mitre.get("technique"):
            incident.techniques[mitre["technique"]] = mitre.get("name", "")
        incident.dst_ips.add(alert.get("dst_ip"))
        stage = stage_of(alert.get("type") or "")
        if stage:
            incident.stages[stage[0]] = stage[1]
        incident.max_score = max(incident.max_score, float(alert.get("score") or 0))
        if rank(severity) >= rank(incident.base_severity):
            incident.type = alert.get("type") or incident.type  # type de l'alerte la plus grave
        incident.base_severity = max_severity(incident.base_severity, severity)
        if intel:
            merged = dict(incident.threat_intel or {})
            if intel.get("ip"):
                merged["ip"] = intel["ip"]
            domains = {d["matched"]: d for d in (merged.get("domains") or []) + (intel.get("domains") or [])}
            merged["domains"] = list(domains.values())[:10]
            incident.threat_intel = merged
        incident.severity = bump(incident.base_severity) if len(incident.detectors) >= 2 else incident.base_severity
        if ti_confidence(incident.threat_intel) == "high":
            incident.severity = bump(incident.severity)
        incident.alerts = ([_summary(alert)] + incident.alerts)[:MAX_ALERTS_PER_INCIDENT]
        incident.updated_at_ms = int(time.time() * 1000)
        self.incidents.move_to_end(incident.id)
        return incident, created

    def is_duplicate(self, alert_id: Optional[str]) -> bool:
        """Vrai si l'alerte a déjà été vue ; sinon la mémorise (fenêtre LRU bornée)."""
        if not alert_id:
            return False
        if alert_id in self.seen_ids:
            return True
        self.seen_ids[alert_id] = None
        if len(self.seen_ids) > MAX_SEEN_IDS:
            self.seen_ids.popitem(last=False)
        return False

    def set_status(self, incident_id: str, status: str, by: str = "", at_ms: Optional[int] = None,
                   note: str = "") -> Optional[Incident]:
        if status not in STATUSES:
            raise ValueError(f"statut inconnu : {status}")
        incident = self.incidents.get(incident_id)
        if incident is None:
            return None
        at_ms = int(at_ms or time.time() * 1000)
        incident.history.append({"status": status, "by": by, "at_ms": at_ms, "note": note,
                                 "from": incident.status})
        del incident.history[:-MAX_ALERTS_PER_INCIDENT]
        incident.status = status
        incident.updated_at_ms = at_ms
        return incident

    def listing(self, limit: int = 200, include_closed: bool = True, ip_prefix: str = "") -> list[dict]:
        items = [i for i in self.incidents.values()
                 if (include_closed or i.status not in CLOSED) and i.src_ip.startswith(ip_prefix)]
        # EF / ENF-12 : critiques en tête, puis les plus récentes
        items.sort(key=lambda i: (i.status in CLOSED, -rank(i.severity), -i.last_seen_ms))
        return [i.to_dict() for i in items[:limit]]

    def counts(self) -> dict[str, int]:
        """Incidents ouverts et total, sur tout le magasin. La console ne reçoit que les 200
        premiers incidents (listing) : ses compteurs viennent d'ici, pas de sa liste."""
        closed = sum(1 for i in self.incidents.values() if i.status in CLOSED)
        return {"open": len(self.incidents) - closed, "total": len(self.incidents)}

    def _prune(self) -> None:
        while len(self.incidents) > MAX_INCIDENTS:
            old_id, old = self.incidents.popitem(last=False)
            if self.open_by_ip.get(old.src_ip) == old_id:
                del self.open_by_ip[old.src_ip]
