"""Test d'intégration de bout en bout : topics bruts -> Flink (3 jobs) -> alerts -> API.

    docker compose --profile tests run --rm tester python tests/integration/test_pipeline.py

Chaque scénario utilise sa propre IP (10.99.x.y) pour ne pas se mélanger au trafic du labo.
Un trafic de fond (« battement ») fait avancer les watermarks pendant toute la durée du test.
Résultat : reports/tests/integration.json (+ code de sortie 0 si tout passe).
"""
from __future__ import annotations

import json
import random
import sys
import threading
import time
from pathlib import Path

from kafka_utils import api_get, flow, percentile, producer, ssh_line, tail_consumer, web_line

RUN = random.randint(1, 250)
IP = {name: f"10.99.{RUN}.{i}" for i, name in enumerate(
    ["r1r2", "sqli", "xss", "scan", "flood", "heartbeat", "dlq", "replies"], start=10)}
TIMEOUT_S = 120
REPORT = Path("reports/tests/integration.json")

# (règle, type d'alerte, IP) attendus
EXPECTED = [
    ("R1", "BruteForce", IP["r1r2"]),
    ("R2", "AccountCompromise", IP["r1r2"]),
    ("R5", "WebAttack", IP["sqli"]),
    ("R5", "WebAttack", IP["xss"]),
    ("R3", "PortScan", IP["scan"]),
    ("R4", "ScanThenExploit", IP["scan"]),
    ("R6", "DoS", IP["flood"]),
]
# alertes qui ne doivent pas venir : restes de connexions d'un serveur (bug n° 24)
UNEXPECTED = [("R3", "PortScan", IP["replies"])]


def heartbeat(stop: threading.Event) -> None:
    p = producer()
    i = 0
    while not stop.is_set():
        # plusieurs IP -> plusieurs partitions de events-normalized avancent
        ip = f"10.98.{RUN}.{i % 12}"
        p.produce("raw-web", web_line(ip, f"/index.php?hb={i}"))
        i += 1
        p.poll(0)
        time.sleep(0.1)
    p.flush(5)


def main() -> int:
    alerts_c = tail_consumer("alerts")
    events_c = tail_consumer("events-normalized")
    dlq_c = tail_consumer("dead-letter")
    feats_c = tail_consumer("ip-features")
    p = producer()
    stop = threading.Event()
    threading.Thread(target=heartbeat, args=(stop,), daemon=True).start()
    sent_at: dict[str, float] = {}

    found: dict[tuple, dict] = {}
    received_at: dict[tuple, float] = {}
    normalized: dict[str, int] = {}
    schema_errors: list[str] = []
    dlq: list[dict] = []
    features: dict[str, dict] = {}
    done = threading.Event()

    def consume() -> None:
        # Consommation dès le départ : la latence mesurée est celle du pipeline,
        # pas celle du script de test.
        while not done.is_set():
            for c in (alerts_c, events_c, dlq_c, feats_c):
                msg = c.poll(0.05)
                if msg is None or msg.error():
                    continue
                now = time.time()
                topic = msg.topic()
                data = json.loads(msg.value())
                if topic == "alerts":
                    rule = (data.get("details") or {}).get("rule")
                    key = (rule, data.get("type"), data.get("src_ip"))
                    if (key in EXPECTED or key in UNEXPECTED) and key not in found:
                        found[key] = data
                        received_at[key] = now
                        print(f"  alerte {rule:3} {data['type']:18} {data['src_ip']:15} gravité {data['severity']}")
                elif topic == "events-normalized":
                    if data.get("src_ip", "").startswith(f"10.99.{RUN}."):
                        normalized[data["src_ip"]] = normalized.get(data["src_ip"], 0) + 1
                        missing = {"event_id", "timestamp", "ts_ms", "source", "src_ip", "action"} - set(data)
                        if missing:
                            schema_errors.append(f"{data.get('event_id')}: {missing}")
                elif topic == "dead-letter":
                    if str(RUN) in str(data.get("raw")) or data.get("raw") == "{json tronqué":
                        dlq.append(data)
                elif topic == "ip-features" and data.get("src_ip") == IP["r1r2"]:
                    if data.get("auth_failed", 0) > features.get(IP["r1r2"], {}).get("auth_failed", -1):
                        features[IP["r1r2"]] = data

    consumer = threading.Thread(target=consume, daemon=True)
    consumer.start()

    print(f"Série {RUN} : IP de test 10.99.{RUN}.x")
    # --- R1 + R2 : 25 échecs puis un succès
    for i in range(25):
        p.produce("raw-ssh", ssh_line(IP["r1r2"], ok=False, port=50000 + i), key=IP["r1r2"])
    p.produce("raw-ssh", ssh_line(IP["r1r2"], ok=True), key=IP["r1r2"])
    p.flush(10)
    sent_at["R1"] = sent_at["R2"] = time.time()
    # --- R5 : SQLi et XSS
    p.produce("raw-web", web_line(IP["sqli"], "/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user,password+FROM+users%23"))
    p.produce("raw-web", web_line(IP["xss"], "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C/script%3E"))
    p.flush(10)
    sent_at["R5"] = time.time()
    # --- R3 : 80 ports distincts en quelques secondes
    for port in range(1, 81):
        p.produce("raw-netflow", flow(IP["scan"], port), key=IP["scan"])
    # Cas négatif (bug n° 24) : 80 restes de connexions d'un serveur vers 80 ports éphémères.
    # Ils commencent par un ACK (first_pkt_ack = 1) : R3 ne doit pas y voir un scan.
    for port in range(51001, 51081):
        p.produce("raw-netflow", flow(IP["replies"], port, features={
            "flow_duration": 50.0, "tot_fwd_pkts": 1.0, "ack_flag_cnt": 1.0, "first_pkt_ack": 1.0}),
            key=IP["replies"])
    p.flush(10)
    sent_at["R3"] = time.time()
    # --- R6 : 1 200 requêtes HTTP de la même IP
    for i in range(1200):
        p.produce("raw-web", web_line(IP["flood"], f"/login.php?i={i}"))
        if i % 200 == 0:
            p.poll(0)
    p.flush(10)
    sent_at["R6"] = time.time()
    # --- EF-06 : messages illisibles
    p.produce("raw-web", f"ceci n'est pas un log {RUN}")
    p.produce("raw-netflow", "{json tronqué")
    p.flush(10)
    # --- R4 : attaque web de l'IP qui a scanné, une fois l'alerte PortScan émise
    scan_key = ("R3", "PortScan", IP["scan"])
    deadline = time.time() + 60
    while scan_key not in found and time.time() < deadline:
        time.sleep(0.2)
    time.sleep(1)
    p.produce("raw-web", web_line(IP["scan"], "/vulnerabilities/sqli/?id=1%27+or+%271%27%3D%271"))
    p.flush(10)
    sent_at["R4"] = time.time()

    deadline = time.time() + TIMEOUT_S
    while time.time() < deadline and (any(k not in found for k in EXPECTED) or len(dlq) < 2
                                       or features.get(IP["r1r2"], {}).get("auth_failed") != 25):
        time.sleep(0.2)
    done.set()
    consumer.join(2)
    stop.set()

    time.sleep(2)
    incidents = api_get(f"/api/incidents?limit=1000&ip=10.99.{RUN}.")

    checks = []
    for key in EXPECTED:
        rule = key[0]
        ok = key in found
        latency = received_at[key] - sent_at[rule] if ok else None
        checks.append({"check": f"{rule} {key[1]} ({key[2]})", "ok": ok,
                       "latency_s": round(latency, 2) if latency is not None else None,
                       "severity": found[key]["severity"] if ok else None})
    replies = ("R3", "PortScan", IP["replies"])
    checks.append({"check": f"R3 ignore 80 restes de connexions, first_pkt_ack = 1 ({IP['replies']})",
                   "ok": replies not in found and ("R3", "PortScan", IP["scan"]) in found,
                   "value": (found.get(replies) or {}).get("details")})
    checks.append({"check": "EF-05 événements normalisés (r1r2 : 26 attendus)", "ok": normalized.get(IP["r1r2"]) == 26,
                   "value": normalized.get(IP["r1r2"])})
    checks.append({"check": "EF-05 schéma commun respecté", "ok": not schema_errors, "value": schema_errors[:3]})
    checks.append({"check": "EF-06 2 messages illisibles en dead-letter", "ok": len(dlq) >= 2,
                   "value": [d.get("error") for d in dlq]})
    feat = features.get(IP["r1r2"], {})
    checks.append({"check": "EF-07 features par IP (auth_failed = 25, ratio > 0,9)",
                   "ok": feat.get("auth_failed") == 25 and (feat.get("auth_fail_ratio") or 0) > 0.9,
                   "value": {k: feat.get(k) for k in ("auth_failed", "auth_fail_ratio", "window_start")}})
    by_ip = {i["src_ip"]: i for i in incidents}
    inc = by_ip.get(IP["r1r2"], {})
    checks.append({"check": "EF-12 alertes R1 + R2 regroupées en un incident",
                   "ok": bool(inc) and set(inc.get("types", {})) >= {"BruteForce", "AccountCompromise"},
                   "value": {"count": inc.get("count"), "types": inc.get("types"), "severity": inc.get("severity")}})
    checks.append({"check": "API : un incident par IP de test", "ok": len(incidents) >= 5, "value": len(incidents)})

    latencies = [c["latency_s"] for c in checks if c.get("latency_s") is not None]
    summary = {
        "run": RUN, "passed": sum(c["ok"] for c in checks), "total": len(checks),
        "latency_s": {"min": min(latencies, default=None), "median": percentile(latencies, 50),
                      "max": max(latencies, default=None)},
        "checks": checks,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print()
    for c in checks:
        extra = f"{c['latency_s']} s" if c.get("latency_s") is not None else json.dumps(c.get("value"), ensure_ascii=False)
        print(f"  [{'OK ' if c['ok'] else 'KO '}] {c['check']}  {extra if extra != 'null' else ''}")
    print(f"\n{summary['passed']}/{summary['total']} vérifications réussies — rapport : {REPORT}")
    return 0 if summary["passed"] == summary["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
