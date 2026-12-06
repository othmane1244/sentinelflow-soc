"""Modèle 2 — autoencodeur de détection d'anomalies (EF-09), export ONNX.

    python ml/train_autoencoder.py --holdout Bot

* Entraîné uniquement sur le trafic Normal, avec le prétraitement commun (log + standardisation).
* Seuil initial = 99e percentile de l'erreur de reconstruction sur la validation Normal
  (valeur du cahier des charges) ; ml/calibrate.py le relève si le budget de faux
  positifs l'exige. Les deux valeurs sont gardées dans metadata.json.
* Test « zéro-day » : la famille --holdout n'a été vue par aucun modèle ; on
  mesure la part de ses flux que l'autoencodeur signale (objectif T6 >= 80 %).
  Pour la comparaison, lancer aussi ml/train_xgb.py --holdout <famille>.
"""
from __future__ import annotations

import argparse
import sys

import numpy as np

from common_ml import (MODELS, REPORTS, load_selection, load_split, save_json, scale, set_seed, time_per_row,
                       update_metadata)

try:  # PyTorch est la voie nominale ; l'image ml peut être construite sans (WITH_TORCH=0)
    import torch
    from torch import nn

    from nets import AutoEncoder, reconstruction_error
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False

HIDDEN = (16, 8, 16)


def train_sklearn(x_train: np.ndarray, epochs: int, batch: int, lr: float):
    """Repli sans PyTorch : même architecture (n-16-8-16-n, ReLU, sortie linéaire, MSE, Adam)."""
    from sklearn.neural_network import MLPRegressor

    model = MLPRegressor(hidden_layer_sizes=HIDDEN, activation="relu", solver="adam", learning_rate_init=lr,
                         batch_size=batch, max_iter=epochs, early_stopping=True, validation_fraction=0.1,
                         n_iter_no_change=4, shuffle=True, random_state=42)
    model.fit(x_train, x_train)
    history = [{"epoch": i + 1, "train_loss": float(2 * loss), "val_r2": float(r2)}
               for i, (loss, r2) in enumerate(zip(model.loss_curve_, model.validation_scores_))]
    for h in history:
        print(f"époque {h['epoch']:2d}  train {h['train_loss']:.5f}  val R² {h['val_r2']:.4f}", flush=True)
    return model, history


def sklearn_error(model, x: np.ndarray) -> np.ndarray:
    return ((model.predict(x) - x) ** 2).mean(axis=1)


def export_sklearn_onnx(model, n_features: int, x_check: np.ndarray) -> dict:
    """Graphe ONNX écrit couche par couche (MatMul + Add + Relu), IR 8 / opset 15 :
    lisible par onnxruntime 1.16 (image Flink)."""
    import onnx
    import onnxruntime as ort
    from onnx import TensorProto, helper, numpy_helper

    nodes, inits, cur = [], [], "input"
    last = len(model.coefs_) - 1
    for i, (w, b) in enumerate(zip(model.coefs_, model.intercepts_)):
        inits += [numpy_helper.from_array(w.astype(np.float32), f"W{i}"),
                  numpy_helper.from_array(b.astype(np.float32), f"b{i}")]
        nodes += [helper.make_node("MatMul", [cur, f"W{i}"], [f"m{i}"]),
                  helper.make_node("Add", [f"m{i}", f"b{i}"], [f"a{i}" if i < last else "output"])]
        cur = f"a{i}"
        if i < last:
            nodes.append(helper.make_node("Relu", [cur], [f"r{i}"]))
            cur = f"r{i}"
    graph = helper.make_graph(
        nodes, "autoencoder",
        [helper.make_tensor_value_info("input", TensorProto.FLOAT, ["batch", n_features])],
        [helper.make_tensor_value_info("output", TensorProto.FLOAT, ["batch", n_features])], inits)
    onx = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 15)], producer_name="cyberstream")
    onx.ir_version = 8
    onnx.checker.check_model(onx)
    path = MODELS / "autoencoder.onnx"
    MODELS.mkdir(parents=True, exist_ok=True)
    onnx.save(onx, str(path))
    session = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
    x_check = x_check.astype(np.float32)
    diff = float(np.max(np.abs(session.run(None, {"input": x_check})[0] - model.predict(x_check))))
    if diff > 1e-3:
        raise SystemExit(f"L'export ONNX de l'autoencodeur diverge (écart max {diff:.2e})")
    latency = time_per_row(lambda row: session.run(None, {"input": row}), x_check)
    print(f"ONNX vérifié (écart max {diff:.1e}), {latency:.0f} µs par flux")
    return {"path": path.name, "max_abs_diff": diff, "latency_us_per_flow": latency}


def train(model, x_train: np.ndarray, x_val: np.ndarray, epochs: int, batch: int, lr: float,
          patience: int = 4) -> list[dict]:
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    loss_fn = nn.MSELoss()
    data = torch.as_tensor(x_train)
    best, best_state, wait, history = float("inf"), None, 0, []
    generator = torch.Generator().manual_seed(42)
    for epoch in range(1, epochs + 1):
        model.train()
        order = torch.randperm(len(data), generator=generator)
        total = 0.0
        for i in range(0, len(data), batch):
            chunk = data[order[i : i + batch]]
            optimizer.zero_grad()
            loss = loss_fn(model(chunk), chunk)
            loss.backward()
            optimizer.step()
            total += loss.item() * len(chunk)
        val_loss = float(reconstruction_error(model, x_val).mean())
        history.append({"epoch": epoch, "train_loss": total / len(data), "val_loss": val_loss})
        print(f"époque {epoch:2d}  train {total / len(data):.5f}  val {val_loss:.5f}", flush=True)
        if val_loss < best - 1e-6:
            best, wait = val_loss, 0
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
        else:
            wait += 1
            if wait >= patience:
                print("arrêt anticipé")
                break
    if best_state is not None:
        model.load_state_dict(best_state)
    return history


def export_onnx(model, n_features: int, x_check: np.ndarray) -> dict:
    import onnxruntime as ort

    path = MODELS / "autoencoder.onnx"
    MODELS.mkdir(parents=True, exist_ok=True)
    model.eval()
    torch.onnx.export(
        model, torch.zeros(1, n_features), str(path), input_names=["input"], output_names=["output"],
        dynamic_axes={"input": {0: "batch"}, "output": {0: "batch"}}, opset_version=17,
    )
    session = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
    with torch.no_grad():
        expected = model(torch.as_tensor(x_check)).numpy()
    diff = float(np.max(np.abs(session.run(None, {"input": x_check})[0] - expected)))
    if diff > 1e-4:
        raise SystemExit(f"L'export ONNX de l'autoencodeur diverge (écart max {diff:.2e})")
    latency = time_per_row(lambda row: session.run(None, {"input": row}), x_check)
    print(f"ONNX vérifié (écart max {diff:.1e}), {latency:.0f} µs par flux")
    return {"path": path.name, "max_abs_diff": diff, "latency_us_per_flow": latency}


def plots(err_normal, err_attack, threshold, fpr, tpr, auc) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, (a, b) = plt.subplots(1, 2, figsize=(12, 4.5))
    bins = np.logspace(np.log10(max(min(err_normal.min(), err_attack.min()), 1e-6)),
                       np.log10(max(err_normal.max(), err_attack.max())), 80)
    a.hist(err_normal, bins=bins, alpha=0.6, label="Normal", density=True)
    a.hist(err_attack, bins=bins, alpha=0.6, label="Attaques", density=True)
    a.axvline(threshold, color="red", linestyle="--", label="seuil p99")
    a.set_xscale("log")
    a.set_xlabel("Erreur de reconstruction (MSE)")
    a.legend()
    b.plot(fpr, tpr)
    b.plot([0, 1], [0, 1], color="grey", linestyle=":")
    b.set_xlabel("Taux de faux positifs")
    b.set_ylabel("Taux de vrais positifs")
    b.set_title(f"ROC — AUC {auc:.3f}")
    fig.tight_layout()
    REPORTS.mkdir(parents=True, exist_ok=True)
    fig.savefig(REPORTS / "autoencoder_roc.png", dpi=130)
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--holdout", default="Bot", help="famille d'attaques « zéro-day »")
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--batch", type=int, default=1024)
    parser.add_argument("--lr", type=float, default=1e-3)
    parser.add_argument("--percentile", type=float, default=99.0)
    args = parser.parse_args()
    set_seed()
    from sklearn.metrics import roc_auc_score, roc_curve

    selection = load_selection()
    train_df, val_df, test_df = load_split("train"), load_split("val"), load_split("test")
    x_train = scale(train_df[train_df["label"] == "Normal"], selection)
    x_val_normal = scale(val_df[val_df["label"] == "Normal"], selection)
    n_features = x_train.shape[1]
    print(f"{len(x_train):,} flux Normal pour l'entraînement, {n_features} features")

    if HAS_TORCH:
        backend = f"PyTorch {torch.__version__}"
        model = AutoEncoder(n_features)
        history = train(model, x_train, x_val_normal, args.epochs, args.batch, args.lr)

        def error(x):
            return reconstruction_error(model, x)
    else:
        import sklearn
        backend = f"scikit-learn {sklearn.__version__} (PyTorch absent)"
        model, history = train_sklearn(x_train, args.epochs, args.batch, args.lr)

        def error(x):
            return sklearn_error(model, x)
    print(f"moteur : {backend}")
    threshold = float(np.percentile(error(x_val_normal), args.percentile))

    x_test = scale(test_df, selection)
    err = error(x_test)
    labels = test_df["label"].to_numpy()
    is_attack = labels != "Normal"
    flagged = err > threshold
    auc = float(roc_auc_score(is_attack, err))
    fpr, tpr, _ = roc_curve(is_attack, err)
    recall_by_family = {
        fam: float(flagged[labels == fam].mean()) for fam in sorted(set(labels)) if fam != "Normal"
    }
    metrics = {
        "threshold": threshold,
        "percentile": args.percentile,
        "auc": auc,
        "false_positive_rate": float(flagged[~is_attack].mean()),
        "recall_all_attacks": float(flagged[is_attack].mean()),
        "recall_by_family": recall_by_family,
        "holdout": {"class": args.holdout, "recall": recall_by_family.get(args.holdout)},
    }
    print(f"AUC {auc:.4f} | FPR {metrics['false_positive_rate']:.3%} | "
          f"rappel attaques {metrics['recall_all_attacks']:.3%} | "
          f"rappel {args.holdout} (zéro-day) {recall_by_family.get(args.holdout, float('nan')):.3%}")

    exporter = export_onnx if HAS_TORCH else export_sklearn_onnx
    onnx_info = exporter(model, n_features, x_test[:2000])
    plots(err[~is_attack], err[is_attack], threshold, fpr, tpr, auc)
    save_json({"model": f"AutoEncoder {n_features}-16-8-16-{n_features}", "backend": backend, "history": history, "test": metrics, "onnx": onnx_info},
              REPORTS / "autoencoder.json")
    update_metadata(autoencoder={"file": "autoencoder.onnx", "threshold_p99": threshold,
                                 **{k: metrics[k] for k in ("threshold", "percentile", "auc", "false_positive_rate")}},
                    decision=None)      # nouveau seuil : à recalibrer (ml/calibrate.py)
    print(f"{MODELS}/autoencoder.onnx et metadata.json mis à jour (calibrer puis publier)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
