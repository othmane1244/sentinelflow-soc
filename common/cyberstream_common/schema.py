"""Schéma commun d'un événement normalisé (cahier des charges, section 6).

Deux champs s'ajoutent au schéma du cahier des charges :
  * ``ts_ms``  : l'horodatage en millisecondes epoch, pour que Flink SQL en
                 tire le temps d'événement sans analyser de chaîne ;
  * ``label``  : la vérité terrain quand elle existe (rejeu CIC-IDS2017),
                 utile pour mesurer la qualité de la détection en flux.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

SOURCES = ("ssh", "web", "netflow", "replay")
ACTIONS = ("auth_failed", "auth_success", "http_request", "flow")

# Espace de noms fixe : event_id = uuid5(topic:partition:offset) est stable
# d'une exécution à l'autre, donc un rejeu après panne réécrit les mêmes
# documents dans Elasticsearch au lieu d'en créer des doublons.
_NAMESPACE = uuid.UUID("6f1c2d3e-4b5a-4c6d-8e7f-9a0b1c2d3e4f")

_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?\s*(Z|[+-]\d{2}:?\d{2})?$"
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(dt: datetime) -> str:
    """2026-12-10T14:32:05.123Z (millisecondes, UTC)."""
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def to_ms(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def parse_iso(value: str) -> Optional[datetime]:
    """Analyse un horodatage ISO 8601 tolérant (Z, décalage, espace, 0 à 9 décimales).

    ``datetime.fromisoformat`` de Python 3.10 (celui de l'image Flink) refuse
    « Z » et les fractions qui n'ont pas 3 ou 6 chiffres, d'où ce parseur.
    Sans fuseau, l'heure est supposée UTC.
    """
    if not value:
        return None
    m = _ISO_RE.match(value.strip())
    if not m:
        return None
    y, mo, d, h, mi, se, frac, tz = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    tzinfo = timezone.utc
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        tzinfo = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))
    try:
        return datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), micro, tzinfo=tzinfo)
    except ValueError:
        return None


def event_id_from(seed: str) -> str:
    return str(uuid.uuid5(_NAMESPACE, seed))


def make_event(
    *,
    source: str,
    ts: datetime,
    src_ip: str,
    action: str,
    dst_ip: Optional[str] = None,
    dst_port: Optional[int] = None,
    protocol: Optional[str] = None,
    user: Optional[str] = None,
    http: Optional[dict] = None,
    features: Optional[dict] = None,
    label: Optional[str] = None,
    raw: Optional[str] = None,
    event_id: Optional[str] = None,
) -> dict:
    if source not in SOURCES:
        raise ValueError(f"source inconnue : {source}")
    if action not in ACTIONS:
        raise ValueError(f"action inconnue : {action}")
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": to_iso(ts),
        "ts_ms": to_ms(ts),
        "source": source,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "action": action,
        "user": user,
        "http": http,
        "features": features,
        "label": label,
        "raw": raw,
    }


def dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
