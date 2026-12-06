"""Latence de détection sur trafic RÉEL du labo (capture CICFlowMeter -> Filebeat -> Kafka -> Flink).

    docker compose --profile tests run --rm tester python tests/integration/lab_latency.py --attack portscan
    (lancer l'attaque depuis l'hôte quand le script affiche « prêt »)

Suit raw-netflow, events-normalized et alerts pour l'IP de l'attaquant et horodate chaque étape.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from kafka_utils import tail_consumer

ATTACKER = "172.30.0.66"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", default="portscan")
    ap.add_argument("--wait", type=int, default=90)
    args = ap.parse_args()
    consumers = {t: tail_consumer(t) for t in ("raw-netflow", "events-normalized", "alerts")}
    marker = Path("reports/tests/.attack_started")
    marker.unlink(missing_ok=True)
    print("prêt", flush=True)
    # Le marqueur contient l'instant du lancement (date +%s.%N). Il peut exister encore vide
    # pendant que le shell l'écrit : on attend un contenu lisible.
    while True:
        try:
            t0 = float(marker.read_text().strip())
            break
        except (FileNotFoundError, ValueError):
            time.sleep(0.05)
    first: dict[str, float] = {}
    alerts: list[dict] = []
    end = time.time() + args.wait
    while time.time() < end:
        for topic, c in consumers.items():
            for m in c.consume(500, 0.05):
                if m.error() or ATTACKER.encode() not in m.value():
                    continue
                now = time.time()
                if topic == "alerts":
                    d = json.loads(m.value())
                    if d.get("src_ip") != ATTACKER:
                        continue
                    key = f"alerte {d['detector']}:{d['type']}"
                    alerts.append({"t": round(now - t0, 2), "detector": d["detector"], "type": d["type"],
                                   "rule": (d.get("details") or {}).get("rule"),
                                   "window_start": (d.get("details") or {}).get("window_start")})
                    first.setdefault(key, now)
                else:
                    first.setdefault(topic, now)
    result = {"attack": args.attack,
              "first_seen_s": {k: round(v - t0, 2) for k, v in sorted(first.items(), key=lambda kv: kv[1])},
              "alerts": alerts[:40], "alert_count": len(alerts)}
    out = Path(f"reports/tests/lab_latency_{args.attack}.json")
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "alerts"}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
