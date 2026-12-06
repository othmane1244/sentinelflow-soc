"""Références de comparaison du classifieur : Random Forest et MLP PyTorch (section 8).

    python ml/train_baselines.py

Écrit reports/baselines.json et reports/model_comparison.md (avec XGBoost si
reports/xgboost.json existe déjà).
"""
from __future__ import annotations

import argparse
import json
import sys

import numpy as np

from common_ml import (REPORTS, SEED, classification_metrics, encode, load_selection, load_split, present_classes,
                       save_confusion_png, save_json, scale, set_seed, time_per_row)

try:  # image ml construite avec WITH_TORCH=0 : MLP scikit-learn de même forme
    import torch
    from torch import nn

    from nets import MLP
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False


def random_forest(x_train, y_train, x_test, max_rows: int):
    from sklearn.ensemble import RandomForestClassifier

    if len(x_train) > max_rows:
        idx = np.random.default_rng(SEED).choice(len(x_train), max_rows, replace=False)
        x_train, y_train = x_train[idx], y_train[idx]
    model = RandomForestClassifier(n_estimators=100, max_depth=20, min_samples_leaf=2,
                                   class_weight="balanced_subsample", n_jobs=-1, random_state=SEED)
    model.fit(x_train, y_train)
    return model.predict(x_test), time_per_row(model.predict, x_test, n=300)


def mlp_sklearn(x_train, y_train, x_test, epochs: int):
    from sklearn.neural_network import MLPClassifier

    model = MLPClassifier(hidden_layer_sizes=(64, 32), activation="relu", batch_size=2048, max_iter=epochs,
                          early_stopping=True, n_iter_no_change=4, random_state=SEED)
    model.fit(x_train, y_train)
    return model.predict(x_test), time_per_row(model.predict, x_test, n=1000)


def mlp(x_train, y_train, x_val, y_val, x_test, n_classes: int, epochs: int):
    from sklearn.utils.class_weight import compute_class_weight

    if not HAS_TORCH:
        return mlp_sklearn(x_train, y_train, x_test, epochs)

    model = MLP(x_train.shape[1], n_classes)
    weights = compute_class_weight("balanced", classes=np.arange(n_classes), y=y_train) ** 0.5
    loss_fn = nn.CrossEntropyLoss(weight=torch.as_tensor(weights, dtype=torch.float32))
    optimizer = torch.optim.Adam(model.parameters(), lr=1e-3)
    data, target = torch.as_tensor(x_train), torch.as_tensor(y_train)
    generator = torch.Generator().manual_seed(SEED)
    best, best_state = float("inf"), None
    for epoch in range(1, epochs + 1):
        model.train()
        order = torch.randperm(len(data), generator=generator)
        for i in range(0, len(data), 2048):
            batch = order[i : i + 2048]
            optimizer.zero_grad()
            loss = loss_fn(model(data[batch]), target[batch])
            loss.backward()
            optimizer.step()
        model.eval()
        with torch.no_grad():
            val_loss = float(loss_fn(model(torch.as_tensor(x_val)), torch.as_tensor(y_val)))
        print(f"MLP époque {epoch:2d}  val {val_loss:.4f}", flush=True)
        if val_loss < best:
            best, best_state = val_loss, {k: v.clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)
    model.eval()

    def predict(x):
        with torch.no_grad():
            return model(torch.as_tensor(x)).argmax(dim=1).numpy()

    return predict(x_test), time_per_row(predict, x_test, n=1000)


def comparison_table(results: dict) -> str:
    lines = ["| Modèle | Macro-F1 | F1 pondéré | Inférence (µs/flux) |", "|---|---|---|---|"]
    for name, res in results.items():
        t = res["test"]
        lines.append(f"| {name} | {t['macro_f1']:.4f} | {t['weighted_f1']:.4f} | "
                     f"{t.get('latency_us_per_flow', float('nan')):.0f} |")
    classes = next(iter(results.values()))["test"]["classes"]
    lines += ["", "F1 par classe :", "", "| Modèle | " + " | ".join(classes) + " |",
              "|---|" + "---|" * len(classes)]
    for name, res in results.items():
        per = res["test"]["per_class"]
        lines.append(f"| {name} | " + " | ".join(f"{per.get(c, {}).get('f1-score', 0):.3f}" for c in classes) + " |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rf-max-rows", type=int, default=600_000)
    parser.add_argument("--mlp-epochs", type=int, default=15)
    args = parser.parse_args()
    set_seed()

    selection = load_selection()
    train, val, test = load_split("train"), load_split("val"), load_split("test")
    classes = present_classes(train["label"])
    test = test[test["label"].isin(classes)]
    x_train, y_train = scale(train, selection), encode(train["label"], classes)
    x_val, y_val = scale(val, selection), encode(val["label"], classes)
    x_test, y_test = scale(test, selection), encode(test["label"], classes)

    results = {}
    xgb_path = REPORTS / "xgboost.json"
    if xgb_path.exists():
        results["XGBoost"] = json.loads(xgb_path.read_text(encoding="utf-8"))

    print("Random Forest...")
    pred, latency = random_forest(x_train, y_train, x_test, args.rf_max_rows)
    results["Random Forest"] = {"test": {**classification_metrics(y_test, pred, classes), "latency_us_per_flow": latency}}

    print("MLP " + ("PyTorch" if HAS_TORCH else "scikit-learn (PyTorch absent)") + "...")
    pred, latency = mlp(x_train, y_train, x_val, y_val, x_test, len(classes), args.mlp_epochs)
    results["MLP"] = {"test": {**classification_metrics(y_test, pred, classes), "latency_us_per_flow": latency}}

    for name in ("Random Forest", "MLP"):
        m = results[name]["test"]
        print(f"{name}: macro-F1 {m['macro_f1']:.4f}")
        save_confusion_png(m["confusion_matrix"], classes, REPORTS / f"{name.lower().replace(' ', '_')}_confusion.png",
                           f"{name} — macro-F1 {m['macro_f1']:.3f}")
    save_json({k: v for k, v in results.items() if k != "XGBoost"}, REPORTS / "baselines.json")
    table = comparison_table(results)
    (REPORTS / "model_comparison.md").write_text("# Comparaison des classifieurs (jeu de test)\n\n" + table,
                                                encoding="utf-8")
    print(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
