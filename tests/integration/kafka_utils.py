"""Outils communs aux tests d'intégration et de charge (exécutés dans le conteneur « tester »)."""
from __future__ import annotations

import json
import os
import time
import urllib.request
from datetime import datetime, timezone

from confluent_kafka import Consumer, Producer, TopicPartition

KAFKA = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")
API = os.getenv("API_URL", "http://api:8000")


def producer() -> Producer:
    # Idempotent : une nouvelle tentative ne peut pas réordonner les messages d'une partition.
    # Sans cela, l'ordre par IP mesuré après une panne mélangeait les défauts du producteur
    # de test et ceux du pipeline.
    return Producer({"bootstrap.servers": KAFKA, "linger.ms": 5, "acks": "all", "enable.idempotence": True,
                     "queue.buffering.max.messages": 500_000, "compression.type": "lz4"})


def tail_consumer(topic: str, group: str | None = None) -> Consumer:
    """Consommateur placé à la fin du topic (ne voit que les messages produits ensuite)."""
    c = Consumer({"bootstrap.servers": KAFKA, "group.id": group or f"test-{topic}-{time.time_ns()}",
                  "enable.auto.commit": False, "auto.offset.reset": "latest",
                  "isolation.level": "read_committed"})
    meta = c.list_topics(topic, timeout=10).topics[topic]
    parts = []
    for p in meta.partitions:
        _, high = c.get_watermark_offsets(TopicPartition(topic, p), timeout=10)
        parts.append(TopicPartition(topic, p, high))
    c.assign(parts)
    return c


def iso(dt: datetime | None = None) -> str:
    dt = dt or datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def ssh_line(ip: str, ok: bool, user: str = "admin", port: int = 50000) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    msg = (f"Accepted password for {user} from {ip} port {port} ssh2" if ok
           else f"Failed password for {user} from {ip} port {port} ssh2")
    line = f"{stamp} ssh-target sshd[4242]: {msg}"
    return json.dumps({"@timestamp": iso(), "message": line,
                       "fields": {"topic": "raw-ssh", "dst_ip": "172.30.0.10", "dst_port": 22}})


def web_line(ip: str, path: str, status: int = 200, agent: str = "Mozilla/5.0") -> str:
    stamp = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    line = f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 512 "-" "{agent}"'
    return json.dumps({"@timestamp": iso(), "message": line,
                       "fields": {"topic": "raw-web", "dst_ip": "172.30.0.11", "dst_port": 80}})


def flow(ip: str, dst_port: int, features: dict | None = None, source: str = "netflow",
         label: str | None = None) -> str:
    return json.dumps({"source": source, "src_ip": ip, "dst_ip": "172.30.0.10", "src_port": 40000,
                       "dst_port": dst_port, "protocol": 6, "timestamp": iso(), "label": label,
                       "features": features or {"flow_duration": 50.0, "tot_fwd_pkts": 1.0,
                                                "syn_flag_cnt": 1.0, "rst_flag_cnt": 1.0}})


_SESSION: dict = {}


def api_token() -> str:
    """Jeton de l'API (P1.4) : SOC_TOKEN, sinon connexion avec le compte analyste
    (SOC_ANALYST_USER / SOC_ANALYST_PASSWORD, passés au conteneur tester par compose)."""
    if os.getenv("SOC_TOKEN"):
        return os.environ["SOC_TOKEN"]
    password = os.getenv("SOC_ANALYST_PASSWORD", "")
    if not password:
        return ""
    if _SESSION.get("expires_at", 0) - 60 < time.time():
        req = urllib.request.Request(API + "/api/auth/login", method="POST",
                                     headers={"Content-Type": "application/json"},
                                     data=json.dumps({"username": os.getenv("SOC_ANALYST_USER", "analyste"),
                                                      "password": password}).encode())
        with urllib.request.urlopen(req, timeout=10) as r:
            _SESSION.update(json.loads(r.read()))
    return _SESSION["token"]


def api_request(method: str, path: str, body: dict | None = None, token: str | None = None):
    headers = {"Content-Type": "application/json"}
    token = token if token is not None else api_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(API + path, method=method, headers=headers,
                                 data=json.dumps(body).encode() if body is not None else None)
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def api_get(path: str):
    return api_request("GET", path)


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    return s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]
