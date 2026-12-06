"""Validation en direct du ML, étape 2/2 : la stack décide-t-elle comme l'évaluation hors ligne ?

    docker compose run --rm ml python tests/integration/ml_replay_cases.py
    docker compose --profile tests run --rm -T tester python tests/integration/test_ml_replay.py

Chaque flux de test étiqueté part sur raw-netflow avec SA PROPRE IP source
(10.98.<série>.<n>). La déduplication du job 2 (une alerte par IP, type, détecteur, gravité
et minute) ne peut donc pas fusionner deux flux. Pour chaque IP, on compare l'alerte ML
reçue sur « alerts » à la décision attendue, calculée hors ligne par Detector.detect avec
les mêmes modèles.

Le test mesure deux choses :
- l'accord flux par flux : même transformation, mêmes modèles, mêmes seuils dans Flink ;
- la détection en direct par classe.

Sortie : reports/tests/ml_replay.json et ml_replay.md. Code de sortie 0 si l'accord est total.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

from kafka_utils import iso, producer, tail_consumer, web_line

CASES = Path("data/processed/ml_replay_cases.json")
REPORT = Path("reports/tests")
RUN = random.randint(1, 250)
ML_DETECTORS = {"classifier", "autoencoder", "classifier+autoencoder"}
TARGET = "172.30.0.10"


def heartbeat(stop: threading.Event) -> None:
    """Trafic de fond (autre plage d'IP) : fait avancer les watermarks pendant le test."""
    p = producer()
    i = 0
    while not stop.is_set():
        src = f"10.92.{RUN}.{i % 10}"
        p.produce("raw-web", web_line(src, "/index.php"), key=src)
        p.poll(0)
        i += 1
        time.sleep(0.1)
    p.flush(5)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--wait", type=int, default=60, help="attente des alertes après l'envoi (s)")
    args = ap.parse_args()
    if not CASES.exists():
        sys.exit(f"{CASES} absent : lancer d'abord tests/integration/ml_replay_cases.py (image ml)")
    data = json.loads(CASES.read_text(encoding="utf-8"))
    cases = data["cases"]
    if len(cases) > 250:
        sys.exit("au plus 250 cas (une IP par flux dans un /24)")

    alerts_c = tail_consumer("alerts")
    got: dict[str, list[dict]] = defaultdict(list)
    stop = threading.Event()

    def collect():
        while not stop.is_set():
            for m in alerts_c.consume(500, 0.5):
                if m.error():
                    continue
                a = json.loads(m.value())
                if a.get("detector") in ML_DETECTORS and str(a.get("src_ip", "")).startswith(f"10.98.{RUN}."):
                    got[a["src_ip"]].append(a)

    threading.Thread(target=collect, daemon=True).start()
    threading.Thread(target=heartbeat, args=(stop,), daemon=True).start()
    time.sleep(2)

    p = producer()
    ips = []
    for n, case in enumerate(cases, start=1):
        ip = f"10.98.{RUN}.{n}"
        ips.append(ip)
        msg = {"source": "replay", "src_ip": ip, "dst_ip": TARGET, "dst_port": case["dst_port"], "protocol": 6,
               "timestamp": iso(), "label": case["label"], "features": case["features"]}
        p.produce("raw-netflow", json.dumps(msg), key=ip)
        p.poll(0)
    p.flush(15)
    print(f"Série {RUN} : {len(cases)} flux étiquetés envoyés (modèles {data['models_version']}), "
          f"attente des alertes {args.wait} s...", flush=True)
    time.sleep(args.wait)
    stop.set()
    time.sleep(1)

    agree, mismatches = 0, []
    per_class: dict[str, Counter] = defaultdict(Counter)
    for ip, case in zip(ips, cases):
        live = [{k: a.get(k) for k in ("severity", "type", "detector")} for a in got.get(ip, [])]
        expected = case["expected"]
        ok = (not live) if expected is None else (live == [expected])
        agree += ok
        if not ok:
            mismatches.append({"ip": ip, "label": case["label"], "raw_label": case["raw_label"],
                               "expected": expected, "live": live})
        c = per_class[case["label"]]
        c["flows"] += 1
        c["alerted"] += bool(live)
        c["right_type"] += any(a["type"] == case["label"] for a in live)
        c["expected_alerted"] += expected is not None

    result = {
        "run": RUN, "models_version": data["models_version"], "thresholds": data["thresholds"],
        "flows": len(cases), "agreement": agree, "agreement_rate": round(agree / len(cases), 4),
        "per_class": {k: dict(v) for k, v in sorted(per_class.items())},
        "mismatches": mismatches,
    }
    REPORT.mkdir(parents=True, exist_ok=True)
    (REPORT / "ml_replay.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# Validation en direct du ML (rejeu étiqueté)", "",
             f"Série {RUN}, modèles `{data['models_version']}`, seuils du classifieur (low / high) : "
             + (", ".join(f"{c} {t:.3g} / {data['thresholds'].get('class_high', {}).get(c, data['thresholds']['attack_high']):.3g}"
                          for c, t in data["thresholds"]["class_low"].items())
                if data["thresholds"].get("class_low") else
                f"{data['thresholds']['attack_low']} / {data['thresholds']['attack_high']}")
             + f" ; seuil AE {data['thresholds']['ae_threshold']:.4g}.",
             f"{len(cases)} flux du jeu de test, une IP source par flux, envoyés sur `raw-netflow`.", "",
             f"**Accord flux par flux entre Flink et l'évaluation hors ligne : {agree}/{len(cases)}**.", "",
             "| Classe réelle | Flux | Alertés en direct | Bon type | Alertes attendues (hors ligne) |",
             "|---|---|---|---|---|"]
    for cls, c in result["per_class"].items():
        lines.append(f"| {cls} | {c['flows']} | {c['alerted']} | {c['right_type']} | {c['expected_alerted']} |")
    if mismatches:
        lines += ["", "Divergences :", ""] + [f"- {m['ip']} ({m['raw_label']}) : attendu {m['expected']}, "
                                              f"reçu {m['live']}" for m in mismatches[:20]]
    (REPORT / "ml_replay.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if not mismatches else 1


if __name__ == "__main__":
    sys.exit(main())
