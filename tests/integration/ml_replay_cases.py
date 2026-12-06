"""Validation en direct du ML, étape 1/2 : cas de test et décisions attendues.

    docker compose run --rm ml python tests/integration/ml_replay_cases.py --per-class 30

Tire N flux de chaque classe dans data/processed/test.parquet, jamais vus à l'entraînement
ni à la calibration. Pour chacun, calcule la décision attendue avec les modèles publiés
dans models/ et le code exact du job Flink 2 (Detector.detect).
Sortie : data/processed/ml_replay_cases.json, lu par test_ml_replay.py (étape 2/2, à
lancer sur la stack démarrée).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "common"))

import pandas as pd  # noqa: E402

from cyberstream_common.features import CANONICAL_FEATURES  # noqa: E402
from cyberstream_common.inference import Detector  # noqa: E402

OUT = ROOT / "data" / "processed" / "ml_replay_cases.json"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--per-class", type=int, default=30)
    ap.add_argument("--seed", type=int, default=11)
    args = ap.parse_args()

    det = Detector(str(ROOT / "models"), reload_s=1e9)
    if not det.ready:
        sys.exit("modèles absents de models/ : lancer ml/promote.py")
    test = pd.read_parquet(ROOT / "data" / "processed" / "test.parquet")
    cases = []
    for label, group in test.groupby("label", sort=True):
        sample = group.sample(min(args.per_class, len(group)), random_state=args.seed)
        for _, row in sample.iterrows():
            feats = {k: float(row[k]) for k in CANONICAL_FEATURES if k in row and row[k] == row[k]}
            alert = det.detect("case", feats)
            cases.append({
                "label": str(label),
                "raw_label": str(row.get("raw_label", label)),
                "dst_port": int(row["dst_port"]) if "dst_port" in row and row["dst_port"] == row["dst_port"] else 443,
                "features": feats,
                "expected": None if alert is None else
                {k: alert[k] for k in ("severity", "type", "detector")},
            })
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"models_version": det.version,
                               "thresholds": {"attack_low": det.attack_low, "attack_high": det.attack_high,
                                              "class_low": det.class_low, "class_high": det.class_high,
                                              "ae_threshold": det.ae_threshold},
                               "cases": cases}), encoding="utf-8")
    expected = sum(c["expected"] is not None for c in cases)
    print(f"{len(cases)} cas écrits dans {OUT.relative_to(ROOT)} (modèles {det.version}) ; "
          f"{expected} alertes attendues")
    return 0


if __name__ == "__main__":
    sys.exit(main())
