"""R4 (scan puis exploitation) ne doit se déclencher que sur des preuves fiables.

Avant correctif, deux erreurs du classifieur (un flux pris pour un PortScan puis un autre
pour une WebAttack) suffisaient à produire une alerte CRITIQUE. On injecte directement
des alertes dans le topic « alerts » (que lit le job CEP) pour cinq IP :

    IP   scan (P)                    exploitation (W)          R4 attendu
    .1   ML PortScan, score 0.60     ML WebAttack              non
    .2   ML PortScan, score 0.60     CEP WebAttack (R5)        non  (scan trop incertain)
    .3   CEP PortScan (R3)           ML WebAttack, 0.99        non  (exploitation = signature exigée)
    .4   CEP PortScan (R3)           CEP WebAttack (R5)        oui
    .5   ML PortScan, score 0.97     CEP WebAttack (R5)        oui  (seuil R4_ML_MIN_SCORE = 0.9)
    .6   alerte ScanThenExploit      CEP WebAttack (R5)        non  (une R4 ne relance pas R4 : pas de boucle)
    .7   5 × (R3 puis R5) alternés                             UNE seule R4 (pas d'amplification)

Enfin, aucune autre alerte que R4 ne doit apparaître pour ces IP : le job CEP relit le
topic alerts, une boucle s'y verrait comme des alertes qu'on n'a pas injectées.

    docker compose --profile tests run --rm tester python tests/integration/test_r4_filter.py
"""
from __future__ import annotations

import json
import random
import sys
import time
from pathlib import Path

from kafka_utils import iso, producer, tail_consumer

RUN = random.randint(1, 250)
PREFIX = f"10.96.{RUN}."

CASES = {
    1: (("classifier", 0.60), ("classifier", 0.95), False),
    2: (("classifier", 0.60), ("cep", 1.0), False),
    3: (("cep", 1.0), ("classifier", 0.99), False),
    4: (("cep", 1.0), ("cep", 1.0), True),
    5: (("classifier", 0.97), ("cep", 1.0), True),
}
LOOP_IP, BURST_IP = 6, 7


def alert(ip: str, type_: str, detector: str, score: float, tag: str) -> dict:
    now = int(time.time() * 1000)
    technique = {"PortScan": ("T1046", "Network Service Discovery"),
                 "WebAttack": ("T1190", "Exploit Public-Facing Application")}[type_]
    return {"alert_id": f"r4test-{RUN}-{tag}", "timestamp": iso(), "ts_ms": now, "severity": "medium",
            "type": type_, "detector": detector, "src_ip": ip, "dst_ip": "172.30.0.11", "score": score,
            "mitre": {"technique": technique[0], "name": technique[1]}, "evidence": [f"ev-{tag}"],
            "status": "new", "event_time": iso(), "details": {"test": "r4_filter"}}


def main() -> int:
    out = tail_consumer("alerts")
    p = producer()
    print(f"Série {RUN} : IP {PREFIX}1 à {PREFIX}5")

    for n, ((p_det, p_score), _, _) in CASES.items():
        ip = PREFIX + str(n)
        p.produce("alerts", json.dumps(alert(ip, "PortScan", p_det, p_score, f"{n}P")), key=ip)
    loop_ip = PREFIX + str(LOOP_IP)
    fake_r4 = alert(loop_ip, "PortScan", "cep", 1.0, "6P")
    fake_r4.update(type="ScanThenExploit", severity="critical")      # sortie de R4 réinjectée
    p.produce("alerts", json.dumps(fake_r4), key=loop_ip)
    p.flush(10)
    time.sleep(2)  # le scan doit précéder l'exploitation dans le temps de traitement
    p.produce("alerts", json.dumps(alert(loop_ip, "WebAttack", "cep", 1.0, "6W")), key=loop_ip)
    burst_ip = PREFIX + str(BURST_IP)
    for k in range(5):                     # scan long + sqlmap : R3 et R5 alternent
        p.produce("alerts", json.dumps(alert(burst_ip, "PortScan", "cep", 1.0, f"7P{k}")), key=burst_ip)
        p.flush(10)
        time.sleep(0.3)
        p.produce("alerts", json.dumps(alert(burst_ip, "WebAttack", "cep", 1.0, f"7W{k}")), key=burst_ip)
        p.flush(10)
        time.sleep(0.3)
    sent = time.time()
    for n, (_, (w_det, w_score), _) in CASES.items():
        ip = PREFIX + str(n)
        p.produce("alerts", json.dumps(alert(ip, "WebAttack", w_det, w_score, f"{n}W")), key=ip)
    p.flush(10)

    fired: dict[int, float] = {}
    r4_ids: dict[int, set] = {}
    unexpected: list[str] = []
    deadline = time.time() + 30
    while time.time() < deadline:
        m = out.poll(0.5)
        if m is None or m.error():
            continue
        d = json.loads(m.value())
        ip = str(d.get("src_ip", ""))
        if not ip.startswith(PREFIX) or str(d.get("alert_id", "")).startswith(f"r4test-{RUN}-"):
            continue                                       # alertes injectées par ce test
        n = int(ip.rsplit(".", 1)[1])
        if d.get("type") == "ScanThenExploit":
            fired.setdefault(n, round(time.time() - sent, 2))
            r4_ids.setdefault(n, set()).add(d["alert_id"])
        else:
            unexpected.append(f"{ip} {d.get('detector')}:{d.get('type')}")
        if set(fired) >= {n for n, c in CASES.items() if c[2]} | {BURST_IP} and time.time() - sent > 15:
            break  # les cas positifs sont là, on laisse 15 s aux faux positifs pour apparaître
    out.close()

    checks = []
    for n, (scan, web, expected) in CASES.items():
        got = n in fired
        checks.append({"ip": PREFIX + str(n), "scan": f"{scan[0]}@{scan[1]}", "web": f"{web[0]}@{web[1]}",
                       "expected_r4": expected, "got_r4": got, "latency_s": fired.get(n),
                       "ok": got == expected})
        print(f"  {'OK ' if got == expected else 'KO '} {PREFIX}{n}  scan={scan}  web={web}  "
              f"R4 attendu={expected}  obtenu={got}" + (f" ({fired[n]} s)" if got else ""))
    loop_ok = LOOP_IP not in fired
    checks.append({"ip": PREFIX + str(LOOP_IP), "scan": "ScanThenExploit réinjectée", "web": "cep@1.0",
                   "expected_r4": False, "got_r4": not loop_ok, "ok": loop_ok})
    print(f"  {'OK ' if loop_ok else 'KO '} {PREFIX}{LOOP_IP}  une R4 réinjectée ne sert pas de scan")
    burst = len(r4_ids.get(BURST_IP, ()))
    checks.append({"ip": PREFIX + str(BURST_IP), "scan": "5 × R3", "web": "5 × R5",
                   "expected_r4": 1, "got_r4": burst, "ok": burst == 1})
    print(f"  {'OK ' if burst == 1 else 'KO '} {PREFIX}{BURST_IP}  5 paires scan/exploit -> {burst} R4 (1 attendue)")
    checks.append({"ip": PREFIX + "*", "scan": "-", "web": "-", "expected_r4": "aucune autre alerte",
                   "got_r4": unexpected[:10], "ok": not unexpected})
    print(f"  {'OK ' if not unexpected else 'KO '} aucune alerte non-R4 produite en retour : {unexpected[:5]}")
    result = {"run": RUN, "passed": sum(c["ok"] for c in checks), "total": len(checks), "checks": checks}
    path = Path("reports/tests/r4_filter.json")
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{result['passed']}/{result['total']} -> {path}")
    return 0 if result["passed"] == result["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
