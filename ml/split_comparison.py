"""Pourquoi un découpage chronologique : mêmes flux, même modèle, seul le découpage change.

    python ml/split_comparison.py

Sur CIC-IDS2017, un découpage ALÉATOIRE place des flux voisins dans le temps (même outil,
même session, mêmes paquets à peu de chose près) à la fois dans l'entraînement et dans le
test : le score mesure surtout la mémoire du modèle. Le découpage CHRONOLOGIQUE de
prepare_dataset.py teste au contraire la fin de chaque attaque, que le modèle n'a jamais
vue, comme en production.

Ce script reprend les flux de data/processed (train + val + test), les redécoupe au hasard
dans les mêmes proportions par classe, entraîne le même XGBoost (mêmes paramètres, mêmes
poids, même prétraitement) et compare au résultat chronologique de reports/xgboost.json.
Sortie : reports/ml/split_comparison.json et .md.
"""
from __future__ import annotations

import json
import sys

import numpy as np
import pandas as pd

from common_ml import (REPORTS, SEED, classification_metrics, encode, load_selection, load_split,
                       present_classes, save_json, scale, set_seed)

OUT = REPORTS / "ml"


def random_split(df: pd.DataFrame, sizes: dict[str, pd.Series]) -> dict[str, pd.DataFrame]:
    """Redécoupe au hasard avec, pour chaque classe, les effectifs du découpage chronologique."""
    rng = np.random.default_rng(SEED)
    parts = {name: [] for name in sizes}
    for label, group in df.groupby("label"):
        idx = rng.permutation(group.index.to_numpy())
        start = 0
        for name, counts in sizes.items():
            n = int(counts.get(label, 0))
            parts[name].append(idx[start:start + n])
            start += n
    return {name: df.loc[np.concatenate(idx)] for name, idx in parts.items()}


def main() -> int:
    set_seed()
    from sklearn.utils.class_weight import compute_sample_weight
    from xgboost import XGBClassifier

    chrono_report = REPORTS / "xgboost.json"
    if not chrono_report.exists():
        sys.exit("reports/xgboost.json absent : lancer d'abord ml/train_xgb.py")
    chrono = json.loads(chrono_report.read_text(encoding="utf-8"))
    params = chrono["params"]

    selection = load_selection()
    chrono_parts = {name: load_split(name) for name in ("train", "val", "test")}
    sizes = {name: part["label"].value_counts() for name, part in chrono_parts.items()}
    df = pd.concat(chrono_parts.values(), ignore_index=True)
    parts = random_split(df, sizes)
    classes = present_classes(parts["train"]["label"])

    x_train, y_train = scale(parts["train"], selection), encode(parts["train"]["label"], classes)
    x_val, y_val = scale(parts["val"], selection), encode(parts["val"]["label"], classes)
    x_test, y_test = scale(parts["test"], selection), encode(parts["test"]["label"], classes)
    model = XGBClassifier(
        n_estimators=params.get("n_estimators", 400), max_depth=params.get("max_depth", 8),
        learning_rate=params.get("learning_rate", 0.1), subsample=0.8, colsample_bytree=0.8,
        tree_method="hist", objective="multi:softprob", eval_metric="mlogloss", early_stopping_rounds=30,
        random_state=SEED, n_jobs=-1)
    model.fit(x_train, y_train, sample_weight=compute_sample_weight("balanced", y_train) ** 0.5,
              eval_set=[(x_val, y_val)], verbose=100)
    random_metrics = classification_metrics(y_test, model.predict(x_test), classes)

    def f1(metrics: dict) -> dict:
        return {c: round(float(metrics["per_class"][c]["f1-score"]), 4) for c in classes}

    result = {
        "same_flows": int(len(df)),
        "chronological": {"macro_f1": round(chrono["test"]["macro_f1"], 4),
                          "weighted_f1": round(chrono["test"]["weighted_f1"], 4), "f1": f1(chrono["test"])},
        "random": {"macro_f1": round(random_metrics["macro_f1"], 4),
                   "weighted_f1": round(random_metrics["weighted_f1"], 4), "f1": f1(random_metrics)},
    }
    gap = result["random"]["macro_f1"] - result["chronological"]["macro_f1"]
    result["optimism_macro_f1"] = round(gap, 4)
    OUT.mkdir(parents=True, exist_ok=True)
    save_json(result, OUT / "split_comparison.json")

    lines = ["# Découpage aléatoire contre découpage chronologique", "",
             f"Mêmes {len(df):,} flux, même XGBoost, même prétraitement : seul le découpage change.", "",
             "| Découpage | Macro-F1 | F1 pondéré | " + " | ".join(classes) + " |",
             "|---|---|---|" + "---|" * len(classes)]
    for name, key in (("aléatoire (fuite temporelle)", "random"), ("chronologique (retenu)", "chronological")):
        r = result[key]
        lines.append(f"| {name} | {r['macro_f1']:.4f} | {r['weighted_f1']:.4f} | "
                     + " | ".join(f"{r['f1'][c]:.3f}" for c in classes) + " |")
    lines += ["", f"Le découpage aléatoire surestime le macro-F1 de **{gap:+.4f}** : il mesure la capacité "
              "à reconnaître des flux quasi identiques à ceux de l'entraînement, pas à détecter la suite d'une "
              "attaque.", ""]
    (OUT / "split_comparison.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
