"""P0.5 — les statuts des incidents survivent à un redémarrage de l'API.

    python tests/integration/test_status_persistence.py --phase set     # dans le conteneur tester
    docker compose restart api                                          # sur l'hôte
    python tests/integration/test_status_persistence.py --phase check

ou d'un bloc : bash tests/integration/status_persistence.sh

Phase « set » : deux IP de test lèvent des alertes. L'incident de A passe « in_progress »
puis « resolved », une nouvelle alerte de A ouvre alors un 2e incident ; l'incident de B
est classé « false_positive ». Phase « check » : après redémarrage, mêmes identifiants,
mêmes statuts, même historique, et la nouvelle alerte n'a pas été réabsorbée.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

from kafka_utils import api_get, api_request, iso, producer

STATE = Path("reports/tests/.status_persistence.json")
REPORT = Path("reports/tests/status_persistence.json")


def alert(ip: str, tag: str) -> dict:
    return {"alert_id": f"persist-{ip}-{tag}", "timestamp": iso(), "ts_ms": int(time.time() * 1000),
            "severity": "high", "type": "BruteForce", "detector": "cep", "src_ip": ip, "dst_ip": "172.30.0.10",
            "score": 1.0, "mitre": {"technique": "T1110", "name": "Brute Force"}, "evidence": [tag],
            "status": "new", "event_time": iso(), "details": {"rule": "R1", "test": "persistence"}}


def incidents(ip: str) -> list[dict]:
    return sorted(api_get(f"/api/incidents?limit=50&ip={ip}"), key=lambda i: i["first_seen_ms"])


def wait_incidents(ip: str, n: int, timeout: float = 30) -> list[dict]:
    end = time.time() + timeout
    while time.time() < end:
        found = [i for i in incidents(ip) if i["src_ip"] == ip]
        if len(found) >= n:
            return found
        time.sleep(0.5)
    raise SystemExit(f"{ip} : {n} incident(s) attendu(s), pas reçu(s)")


def phase_set() -> int:
    run = random.randint(1, 250)
    ip_a, ip_b = f"10.95.{run}.1", f"10.95.{run}.2"
    p = producer()
    for ip, tag in ((ip_a, "1"), (ip_b, "1")):
        p.produce("alerts", json.dumps(alert(ip, tag)), key=ip)
    p.flush(10)
    inc_a = wait_incidents(ip_a, 1)[0]
    inc_b = wait_incidents(ip_b, 1)[0]
    api_request("PATCH", f"/api/incidents/{inc_a['id']}", {"status": "in_progress", "note": "prise en charge"})
    api_request("PATCH", f"/api/incidents/{inc_a['id']}", {"status": "resolved", "note": "IP bloquée"})
    api_request("PATCH", f"/api/incidents/{inc_b['id']}", {"status": "false_positive", "note": "scanner interne"})
    time.sleep(1)
    p.produce("alerts", json.dumps(alert(ip_a, "2")), key=ip_a)   # après la résolution
    p.flush(10)
    before = {ip: wait_incidents(ip, n) for ip, n in ((ip_a, 2), (ip_b, 1))}
    STATE.write_text(json.dumps({"ips": [ip_a, ip_b], "before": before}), encoding="utf-8")
    for ip, items in before.items():
        print(ip, [(i["id"], i["status"], i["count"]) for i in items])
    return 0


def phase_check() -> int:
    saved = json.loads(STATE.read_text(encoding="utf-8"))
    end = time.time() + 120
    while time.time() < end:                      # l'API rejoue tout le topic alerts
        try:
            if api_get("/api/health").get("replay_done"):
                break
        except Exception:  # noqa: BLE001 - API encore en démarrage
            pass
        time.sleep(1)
    health = api_get("/api/health")
    checks = []
    for ip in saved["ips"]:
        before = [(i["id"], i["status"], i["count"], [(h["from"], h["status"], h["note"]) for h in i["history"]])
                  for i in saved["before"][ip]]
        after = [(i["id"], i["status"], i["count"], [(h["from"], h["status"], h["note"]) for h in i["history"]])
                 for i in incidents(ip) if i["src_ip"] == ip]
        ok = before == after
        checks.append({"ip": ip, "ok": ok, "before": before, "after": after})
        print(f"  {'OK ' if ok else 'KO '} {ip}")
        for row in after:
            print(f"       {row[0]}  {row[1]:<15} {row[2]} alerte(s)  historique {[h[1] for h in row[3]]}")
    result = {"passed": sum(c["ok"] for c in checks), "total": len(checks), "health": health, "checks": checks}
    REPORT.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{result['passed']}/{result['total']} -> {REPORT}  (journal relu : "
          f"{health.get('status_events_replayed')} changements, orphelins {health.get('status_orphans')})")
    return 0 if result["passed"] == result["total"] else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", choices=("set", "check"), required=True)
    sys.exit(phase_set() if ap.parse_args().phase == "set" else phase_check())
