"""Sonde d'état : un motif CEP commencé AVANT une panne doit s'achever APRÈS.

R2 (AccountCompromise) = au moins 20 échecs SSH puis un succès, en 5 minutes.

    --phase before : 22 échecs SSH pour une IP de test. On attend l'alerte R1, preuve que
                     le job CEP les a traités (ils sont dans l'état du motif R2).
    --phase after  : (après la panne et la reprise) le succès SSH. R2 ne peut se déclencher
                     que si les 22 échecs ont été restaurés depuis le checkpoint : sans état,
                     un succès seul ne forme aucun motif.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import threading
import time
from pathlib import Path

from kafka_utils import producer, ssh_line, tail_consumer, web_line

STATE = Path("reports/tests/.state_probe.json")


def wait_alert(consumer, ip: str, type_: str, timeout: float) -> float | None:
    start, end = time.time(), time.time() + timeout
    while time.time() < end:
        m = consumer.poll(0.5)
        if m is None or m.error():
            continue
        d = json.loads(m.value())
        if d.get("src_ip") == ip and d.get("type") == type_:
            return round(time.time() - start, 2)
    return None


def heartbeat(stop: threading.Event, run: int) -> None:
    """Fait avancer le watermark (temps-événement) pendant l'attente de R2."""
    p = producer()
    i = 0
    while not stop.is_set():
        ip = f"10.94.{run}.{100 + i % 10}"
        p.produce("raw-web", web_line(ip, "/index.php"), key=ip)
        p.poll(0)
        i += 1
        time.sleep(0.2)
    p.flush(5)


def phase_before() -> int:
    run = random.randint(1, 250)
    ip = f"10.94.{run}.1"
    alerts = tail_consumer("alerts")
    p = producer()
    for k in range(22):
        p.produce("raw-ssh", ssh_line(ip, ok=False, port=50000 + k), key=ip)
    p.flush(10)
    stop = threading.Event()
    threading.Thread(target=heartbeat, args=(stop, run), daemon=True).start()
    r1 = wait_alert(alerts, ip, "BruteForce", 60)
    stop.set()
    STATE.write_text(json.dumps({"ip": ip, "run": run, "failures_sent_at": time.time(), "r1_after_s": r1}),
                     encoding="utf-8")
    print(json.dumps({"phase": "before", "ip": ip, "r1_after_s": r1}))
    return 0 if r1 is not None else 1


def phase_after() -> int:
    saved = json.loads(STATE.read_text(encoding="utf-8"))
    ip, run = saved["ip"], saved["run"]
    alerts = tail_consumer("alerts")
    p = producer()
    p.produce("raw-ssh", ssh_line(ip, ok=True, port=51000), key=ip)
    p.flush(10)
    stop = threading.Event()
    threading.Thread(target=heartbeat, args=(stop, run), daemon=True).start()
    r2 = wait_alert(alerts, ip, "AccountCompromise", 90)
    stop.set()
    result = {"phase": "after", "ip": ip, "failures_age_s": round(time.time() - saved["failures_sent_at"], 1),
              "r2_after_s": r2, "state_restored": r2 is not None}
    print(json.dumps(result))
    return 0 if r2 is not None else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", choices=("before", "after"), required=True)
    sys.exit(phase_before() if ap.parse_args().phase == "before" else phase_after())
