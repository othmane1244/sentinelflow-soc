"""Parseurs des sources brutes vers le schéma commun (job Flink 1, EF-05 / EF-06).

Point d'entrée : :func:`normalize_record`. Il ne lève jamais d'exception et
renvoie toujours un triplet ``(kind, key, payload)`` :

* ``("ok",   src_ip, json_evenement)``  -> topic events-normalized
* ``("dlq",  topic,  json_erreur)``     -> topic dead-letter
* ``("skip", None,   None)``            -> ligne valide mais sans intérêt
                                           (ex. « Connection closed » de sshd)

Formats acceptés :
* enveloppe Filebeat (JSON avec ``message``, ``fields``, ``@timestamp``) ;
* ligne brute (production directe dans le topic) ;
* raw-netflow : flux JSON (producteur de rejeu, ou ligne JSON lue par Filebeat).
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import unquote_plus

from .features import FLOW_MARKERS, clean_features, protocol_name
from .schema import dumps, event_id_from, make_event, parse_iso, to_iso, utcnow
from .signatures import web_signature

MAX_RAW = 2048

# --- syslog : format RFC 3339 (rsyslog Ubuntu 24.04) ou BSD (« Dec 10 14:32:05 »)
_SYSLOG_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
_SYSLOG_BSD = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
_SSH_FAILED = re.compile(
    r"^Failed (?P<method>password|publickey|none|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S*) from " + _IP + r" port (?P<port>\d+)"
)
_SSH_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from " + _IP + r" port (?P<port>\d+)"
)

# --- Apache « combined »
_APACHE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


class ParseError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Utilitaires
# ---------------------------------------------------------------------------
def _valid_ip(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _require_ip(value: Optional[str], what: str) -> str:
    ip = _valid_ip(value)
    if ip is None:
        raise ParseError(f"{what} invalide : {value!r}")
    return ip


def _bsd_timestamp(text: str, now: datetime) -> datetime:
    """« Dec 10 14:32:05 » n'a pas d'année : on prend l'année courante, sauf si
    la date tombe dans le futur (passage du 31/12 au 01/01)."""
    month, day, clock = text.split()
    h, m, s = (int(x) for x in clock.split(":"))
    ts = datetime(now.year, _MONTHS[month], int(day), h, m, s, tzinfo=timezone.utc)
    if (ts - now).days >= 1:
        ts = ts.replace(year=now.year - 1)
    return ts


def _apache_timestamp(text: str) -> datetime:
    """« 10/Dec/2026:14:32:05 +0000 » (indépendant de la locale)."""
    stamp, _, offset = text.partition(" ")
    date_part, h, m, s = stamp.split(":")
    day, month, year = date_part.split("/")
    ts = datetime(int(year), _MONTHS[month], int(day), int(h), int(m), int(s), tzinfo=timezone.utc)
    if offset and offset[0] in "+-" and len(offset) == 5:
        sign = 1 if offset[0] == "+" else -1
        minutes = int(offset[1:3]) * 60 + int(offset[3:5])
        ts = ts - sign * timedelta(minutes=minutes)
    return ts


def _unwrap(value: str) -> tuple[str, dict, Optional[datetime], Optional[dict]]:
    """Retire l'enveloppe éventuelle.

    Renvoie (ligne, champs Filebeat, horodatage d'ingestion, objet JSON direct).
    """
    text = value.strip()
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return value, {}, None, None
        if isinstance(obj, dict) and "message" in obj:
            fields = obj.get("fields") or {}
            ingest = parse_iso(obj.get("@timestamp", "")) if isinstance(obj.get("@timestamp"), str) else None
            return str(obj["message"]), fields if isinstance(fields, dict) else {}, ingest, None
        if isinstance(obj, dict):
            return value, {}, None, obj
    return value, {}, None, None


# ---------------------------------------------------------------------------
# SSH (auth.log)
# ---------------------------------------------------------------------------
def parse_ssh(line: str, fields: dict, now: datetime) -> Optional[dict]:
    m = _SYSLOG_ISO.match(line)
    if m:
        ts = parse_iso(m.group("ts"))
        if ts is None:
            raise ParseError("horodatage syslog illisible")
    else:
        m = _SYSLOG_BSD.match(line)
        if not m:
            raise ParseError("ligne syslog non reconnue")
        ts = _bsd_timestamp(m.group("ts"), now)

    if not m.group("prog").endswith("sshd"):
        return None
    msg = m.group("msg")
    for regex, action in ((_SSH_FAILED, "auth_failed"), (_SSH_ACCEPTED, "auth_success")):
        hit = regex.match(msg)
        if hit:
            return make_event(
                source="ssh",
                ts=ts,
                src_ip=_require_ip(hit.group("ip"), "IP source"),
                dst_ip=_valid_ip(fields.get("dst_ip")),
                dst_port=int(fields.get("dst_port", 22)),
                protocol="TCP",
                action=action,
                user=hit.group("user") or None,
                raw=line[:MAX_RAW],
            )
    return None  # autre message sshd : ignoré


# ---------------------------------------------------------------------------
# Web (access.log Apache)
# ---------------------------------------------------------------------------
def parse_web(line: str, fields: dict) -> dict:
    m = _APACHE.match(line)
    if not m:
        raise ParseError("ligne access.log non reconnue")
    try:
        ts = _apache_timestamp(m.group("ts"))
    except (KeyError, ValueError) as exc:
        raise ParseError(f"horodatage Apache illisible : {exc}") from exc

    request = m.group("req")
    parts = request.split(" ")
    if len(parts) == 3 and parts[2].startswith("HTTP/"):
        method, raw_path = parts[0], parts[1]
    else:  # requête mal formée (sondes nmap, TLS sur port 80...) : on garde le texte
        method, raw_path = None, request
    path = unquote_plus(raw_path)[:MAX_RAW]
    user_agent = m.group("ua")
    return make_event(
        source="web",
        ts=ts,
        src_ip=_require_ip(m.group("ip"), "IP source"),
        dst_ip=_valid_ip(fields.get("dst_ip")),
        dst_port=int(fields.get("dst_port", 80)),
        protocol="TCP",
        action="http_request",
        user=None if m.group("user") == "-" else m.group("user"),
        http={
            "method": method,
            "path": path,
            "status": int(m.group("status")),
            "bytes": 0 if m.group("size") == "-" else int(m.group("size")),
            "user_agent": user_agent,
            "signature": web_signature(path, user_agent),
        },
        raw=line[:MAX_RAW],
    )


# ---------------------------------------------------------------------------
# Flux réseau (CICFlowMeter du labo ou rejeu CIC-IDS2017)
# ---------------------------------------------------------------------------
def parse_flow(obj: dict, now: datetime) -> dict:
    raw = obj.get("features")
    if not isinstance(raw, dict):
        raise ParseError("flux sans dictionnaire 'features'")
    features = clean_features(raw)
    if not features:
        raise ParseError("aucune feature numérique exploitable")
    features.update(clean_features(raw, FLOW_MARKERS))   # hors modèle, lus par la règle R3
    ts = parse_iso(obj["timestamp"]) if isinstance(obj.get("timestamp"), str) else None
    try:
        dst_port = int(float(obj["dst_port"])) if obj.get("dst_port") is not None else None
    except (TypeError, ValueError) as exc:
        raise ParseError(f"dst_port invalide : {obj.get('dst_port')!r}") from exc
    source = obj.get("source") if obj.get("source") in ("netflow", "replay") else "netflow"
    return make_event(
        source=source,
        ts=ts or now,
        src_ip=_require_ip(obj.get("src_ip"), "IP source"),
        dst_ip=_valid_ip(obj.get("dst_ip")),
        dst_port=dst_port,
        protocol=protocol_name(obj.get("protocol")),
        action="flow",
        features=features,
        label=obj.get("label"),
    )


# ---------------------------------------------------------------------------
# Point d'entrée du job de normalisation
# ---------------------------------------------------------------------------
def parse(topic: str, value: str, now: Optional[datetime] = None) -> Optional[dict]:
    """Analyse un message brut ; lève ParseError s'il est mal formé, None s'il est ignoré."""
    now = now or utcnow()
    if value is None or not str(value).strip():
        raise ParseError("message vide")
    line, fields, _ingest, direct = _unwrap(str(value))

    if topic == "raw-ssh":
        return parse_ssh(line.strip(), fields, now)
    if topic == "raw-web":
        return parse_web(line.strip(), fields)
    if topic == "raw-netflow":
        obj = direct
        if obj is None:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ParseError(f"flux non JSON : {exc.msg}") from exc
        if not isinstance(obj, dict):
            raise ParseError("flux JSON qui n'est pas un objet")
        return parse_flow(obj, now)
    raise ParseError(f"topic inconnu : {topic}")


def normalize_record(topic: str, partition: Optional[int], offset: Optional[int], value: Optional[str]):
    """Version sûre de :func:`parse` pour la fonction table de Flink : aucune exception ne sort."""
    now = utcnow()
    try:
        event = parse(topic, value, now)
        if event is None:
            return "skip", None, None
        if partition is not None and offset is not None:
            event["event_id"] = event_id_from(f"{topic}:{partition}:{offset}")
        return "ok", event["src_ip"], dumps(event)
    except Exception as exc:  # noqa: BLE001 - tout message illisible part en dead-letter
        error = {
            "timestamp": to_iso(now),
            "topic": topic,
            "partition": partition,
            "offset": offset,
            "error": f"{type(exc).__name__}: {exc}",
            "raw": (str(value)[:MAX_RAW] if value is not None else None),
        }
        return "dlq", topic or "unknown", dumps(error)
