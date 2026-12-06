"""Compteurs de la console : débit, alertes par gravité, latence, répartitions."""
from __future__ import annotations

import sys
import time
from collections import Counter, deque

from prometheus_client import Counter as PromCounter
from prometheus_client import Gauge, Histogram

ALERTS_TOTAL = PromCounter("cyberstream_alerts_total", "Alertes reçues", ["severity", "type", "detector"])
LATENCY = Histogram("cyberstream_alert_latency_seconds", "Latence événement -> alerte reçue par l'API",
                    buckets=(0.25, 0.5, 1, 2, 3, 4, 5, 7.5, 10, 20, 30, 60))
EVENTS_RATE = Gauge("cyberstream_events_per_second", "Événements normalisés par seconde (moyenne 5 s)")

SERIES_SECONDS = 120
HOUR_MS = 3600 * 1000
MINUTE_MS = 60 * 1000


def _key(value) -> str:
    """Les valeurs catégorielles (gravité, type...) sont internées : les chaînes produites
    par json.loads pour chaque alerte peuvent alors être libérées."""
    return sys.intern(str(value)) if value is not None else ""


class _Bucket:
    __slots__ = ("severity", "type", "technique")

    def __init__(self) -> None:
        self.severity: Counter = Counter()
        self.type: Counter = Counter()
        self.technique: Counter = Counter()


class Stats:
    """Compteurs agrégés par minute sur la dernière heure.

    Version précédente : une file de 200 000 tuples (un par alerte). Au stress test,
    elle plafonnait le compte « dernière heure » à 200 000, gardait en mémoire les
    chaînes de chaque alerte décodée (~165 Mio au total avec les résumés d'incidents)
    et était reparcourue entière à chaque instantané (1 fois par seconde).
    Ici : 60 seaux d'une minute, comptes exacts, mémoire et coût constants.
    """

    def __init__(self) -> None:
        self.events = deque(maxlen=SERIES_SECONDS + 5)   # (seconde, nb événements)
        self.alerts_per_s = deque(maxlen=SERIES_SECONDS + 5)
        self.buckets: dict[int, _Bucket] = {}            # minute -> compteurs
        self.technique_names: dict[str, str] = {}
        self.latencies = deque(maxlen=500)               # ms

    @staticmethod
    def _bump(series: deque, n: int) -> None:
        sec = int(time.time())
        if series and series[-1][0] == sec:
            series[-1] = (sec, series[-1][1] + n)
        else:
            series.append((sec, n))

    def add_events(self, n: int) -> None:
        self._bump(self.events, n)

    def add_alert(self, alert: dict, live: bool) -> None:
        now_ms = int(time.time() * 1000)
        ts = now_ms if alert.get("ts_ms") is None else int(alert["ts_ms"])
        severity, type_ = _key(alert.get("severity")), _key(alert.get("type"))
        ALERTS_TOTAL.labels(severity, type_, _key(alert.get("detector"))).inc()
        if ts >= now_ms - HOUR_MS:
            bucket = self.buckets.get(ts // MINUTE_MS)
            if bucket is None:
                bucket = self.buckets[ts // MINUTE_MS] = _Bucket()
            bucket.severity[severity] += 1
            bucket.type[type_] += 1
            mitre = alert.get("mitre") or {}
            technique = mitre.get("technique")
            if technique:
                technique = _key(technique)
                bucket.technique[technique] += 1
                if technique not in self.technique_names:
                    self.technique_names[technique] = _key(mitre.get("name") or "")
        if live:  # pas de latence pour les alertes relues au démarrage
            latency = max(0, now_ms - ts)
            self.latencies.append(latency)
            LATENCY.observe(latency / 1000)
            self._bump(self.alerts_per_s, 1)

    def _rate(self, series: deque, window: int = 5) -> float:
        now = int(time.time())
        return sum(n for sec, n in series if now - window <= sec < now) / window

    def snapshot(self) -> dict:
        now_ms = int(time.time() * 1000)
        first_minute = (now_ms - HOUR_MS) // MINUTE_MS
        # Les alertes n'arrivent pas toujours dans l'ordre (CEP en retard, relecture au
        # démarrage) : on purge par minute, quel que soit l'ordre d'arrivée.
        for minute in [m for m in self.buckets if m < first_minute]:
            del self.buckets[minute]
        by_severity, by_type, techniques = Counter(), Counter(), Counter()
        for bucket in self.buckets.values():
            by_severity.update(bucket.severity)
            by_type.update(bucket.type)
            techniques.update(bucket.technique)
        lat = sorted(self.latencies)
        events_rate = self._rate(self.events)
        EVENTS_RATE.set(events_rate)

        now = int(time.time())
        events = dict(self.events)
        alerts = dict(self.alerts_per_s)
        series = [{"t": sec * 1000, "events": events.get(sec, 0), "alerts": alerts.get(sec, 0)}
                  for sec in range(now - SERIES_SECONDS, now)]
        return {
            "events_per_s": round(events_rate, 1),
            "alerts_last_hour": {s: by_severity.get(s, 0) for s in ("critical", "high", "medium", "low")},
            "latency_ms": {
                "avg": round(sum(lat) / len(lat)) if lat else None,
                "p95": lat[int(0.95 * (len(lat) - 1))] if lat else None,
                "samples": len(lat),
            },
            "attack_distribution": dict(by_type.most_common()),
            "mitre": {t: {"name": self.technique_names.get(t, ""), "count": c} for t, c in techniques.items()},
            "series": series,
        }
