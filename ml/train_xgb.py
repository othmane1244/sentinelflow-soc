"""Modèle 1 — classifieur supervisé XGBoost (EF-08), export ONNX.

    python ml/train_xgb.py                  # entraîne, évalue, exporte models/classifier.onnx
    python ml/train_xgb.py --holdout Bot    # variante « zéro-day » : Bot retiré du train,
                                            # rapport seulement (comparaison avec l'autoencodeur)
    python ml/train_xgb.py --drop init_fwd_win_byts,init_bwd_win_byts
                                            # ablation : mêmes données sans ces features,
                                            # rapport seulement (pas d'export)

Les modèles sont écrits dans models/staging/ (voir common_ml.MODELS) ; ml/promote.py les publie.
"""
from __future__ import annotations

import argparse
import sys

import numpy as np

from common_ml import (MODELS, REPORTS, SEED, classification_metrics, encode, load_selection, load_split,
                       present_classes, save_confusion_png, save_json, scale, set_seed, time_per_row,
                       update_metadata)


def export_onnx(model, n_features: int, x_check: np.ndarray) -> dict:
    import onnxruntime as ort
    from onnxmltools import convert_xgboost
    from onnxmltools.convert.common.data_types import FloatTensorType

    onx = convert_xgboost(model, initial_types=[("input", FloatTensorType([None, n_features]))], target_opset=15)
    path = MODELS / "classifier.onnx"
    MODELS.mkdir(parents=True, exist_ok=True)
    path.write_bytes(onx.SerializeToString())

    session = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
    onnx_probs = session.run(None, {"input": x_check})[1]
    diff = float(np.max(np.abs(np.asarray(onnx_probs) - model.predict_proba(x_check))))
    if diff > 1e-3:
        raise SystemExit(f"L'export ONNX diverge du modèle XGBoost (écart max {diff:.2e})")
    latency_us = time_per_row(lambda row: session.run(None, {"input": row}), x_check)
    print(f"ONNX vérifié (écart max {diff:.1e}), {latency_us:.0f} µs par flux")
    return {"path": path.name, "max_abs_diff": diff, "latency_us_per_flow": latency_us}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--holdout", help="classe retirée de l'entraînement (pas d'export)")
    parser.add_argument("--drop", default="", help="ablation : features retirées (pas d'export)")
    parser.add_argument("--n-estimators", type=int, default=400)
    parser.add_argument("--max-depth", type=int, default=8)
    parser.add_argument("--learning-rate", type=float, default=0.1)
    args = parser.parse_args()
    set_seed()

    from sklearn.utils.class_weight import compute_sample_weight
    from xgboost import XGBClassifier

    selection = load_selection()
    train, val, test = load_split("train"), load_split("val"), load_split("test")
    if args.holdout:
        train = train[train["label"] != args.holdout]
        val = val[val["label"] != args.holdout]
    classes = present_classes(train["label"])
    print(f"Classes : {classes}")

    drop = [c.strip() for c in args.drop.split(",") if c.strip()]
    unknown = [c for c in drop if c not in selection["features"]]
    if unknown:
        raise SystemExit(f"--drop : {unknown} ne fait pas partie des features sélectionnées")
    cols = [i for i, f in enumerate(selection["features"]) if f not in drop]

    x_train, y_train = scale(train, selection)[:, cols], encode(train["label"], classes)
    x_val, y_val = scale(val, selection)[:, cols], encode(val["label"], classes)

    # Poids « balanced » adoucis (racine carrée) : les classes rares (Bot, WebAttack)
    # comptent davantage sans écraser la précision sur Normal.
    weights = compute_sample_weight("balanced", y_train) ** 0.5

    model = XGBClassifier(
        n_estimators=args.n_estimators, max_depth=args.max_depth, learning_rate=args.learning_rate,
        subsample=0.8, colsample_bytree=0.8, tree_method="hist", objective="multi:softprob",
        eval_metric="mlogloss", early_stopping_rounds=30, random_state=SEED, n_jobs=-1,
    )
    model.fit(x_train, y_train, sample_weight=weights, eval_set=[(x_val, y_val)], verbose=50)

    known = test[test["label"].isin(classes)]
    x_test, y_test = scale(known, selection)[:, cols], encode(known["label"], classes)
    metrics = classification_metrics(y_test, model.predict(x_test), classes)
    report = {"model": "XGBoost", "best_iteration": int(model.best_iteration), "params": model.get_params(),
              "test": metrics}
    print(f"Test : macro-F1 = {metrics['macro_f1']:.4f}, F1 pondéré = {metrics['weighted_f1']:.4f}")

    if drop:
        report["ablation"] = {"dropped": drop, "features_used": len(cols)}
        report["params"] = {k: v for k, v in report["params"].items()
                            if isinstance(v, (int, float, str, bool, type(None)))}
        save_json(report, REPORTS / f"xgboost_ablation_{'-'.join(drop)}.json")
        return 0

    if args.holdout:
        unseen = test[test["label"] == args.holdout]
        if len(unseen):
            pred = model.predict(scale(unseen, selection))
            as_normal = float(np.mean(np.asarray(classes)[pred] == "Normal"))
            report["holdout"] = {"class": args.holdout, "rows": len(unseen), "predicted_normal": as_normal}
            print(f"{args.holdout} jamais vu : {as_normal:.1%} des flux classés Normal")
        save_json(report, REPORTS / f"xgboost_holdout_{args.holdout}.json")
        return 0

    report["onnx"] = export_onnx(model, x_train.shape[1], x_test[:2000])
    report["test"]["latency_us_per_flow"] = report["onnx"]["latency_us_per_flow"]
    report["params"] = {k: v for k, v in report["params"].items() if isinstance(v, (int, float, str, bool, type(None)))}
    save_json(report, REPORTS / "xgboost.json")
    save_confusion_png(metrics["confusion_matrix"], classes, REPORTS / "xgboost_confusion.png",
                       f"XGBoost — macro-F1 {metrics['macro_f1']:.3f}")
    update_metadata(
        features=selection["features"],
        classes=classes,
        transform=selection.get("transform", "none"),
        scaler=selection["scaler"],
        classifier={"file": "classifier.onnx", "macro_f1": metrics["macro_f1"],
                    "weighted_f1": metrics["weighted_f1"]},
        decision=None,          # nouveau modèle : seuils à recalibrer (ml/calibrate.py)
    )
    print(f"{MODELS}/classifier.onnx et metadata.json mis à jour (publier avec ml/promote.py)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
