"""Chemins, graines, chargement des jeux et écriture des métadonnées du modèle."""
from __future__ import annotations

import json
import os
import random
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "common"))  # exécution hors Docker sans installer le paquet

from cyberstream_common.features import CLASSES  # noqa: E402

DATA = ROOT / "data"
PROCESSED = DATA / "processed"
# Les entraînements écrivent dans models/staging/ : le job Flink, qui lit models/, ne
# voit jamais un ensemble à moitié mis à jour (nouveau classifieur, ancien autoencodeur).
# ml/promote.py publie ensuite la version complète et vérifiée dans models/.
LIVE_MODELS = ROOT / "models"
MODELS = Path(os.getenv("CS_MODELS_DIR", str(LIVE_MODELS / "staging")))
REPORTS = ROOT / "reports"
SEED = 42


def set_seed(seed: int = SEED) -> None:
    """ENF-10 : graines fixées pour des entraînements reproductibles."""
    random.seed(seed)
    np.random.seed(seed)
    os.environ["PYTHONHASHSEED"] = str(seed)
    try:
        import torch

        torch.manual_seed(seed)
        torch.use_deterministic_algorithms(True, warn_only=True)
    except ImportError:
        pass


def load_selection() -> dict:
    path = PROCESSED / "selection.json"
    if not path.exists():
        sys.exit("selection.json introuvable : lancer d'abord ml/prepare_dataset.py")
    return json.loads(path.read_text(encoding="utf-8"))


def load_split(name: str) -> pd.DataFrame:
    return pd.read_parquet(PROCESSED / f"{name}.parquet")


def scale(df: pd.DataFrame, selection: dict) -> np.ndarray:
    """Même prétraitement que le job Flink (cyberstream_common.preprocessing)."""
    from cyberstream_common.preprocessing import preprocess

    mean = np.asarray(selection["scaler"]["mean"], dtype=np.float32)
    std = np.asarray(selection["scaler"]["scale"], dtype=np.float32)
    std[std == 0] = 1.0
    return preprocess(df[selection["features"]].to_numpy(dtype=np.float32), mean, std,
                      selection.get("transform", "none"))


def encode(labels: pd.Series, classes: list[str]) -> np.ndarray:
    index = {c: i for i, c in enumerate(classes)}
    return labels.map(index).to_numpy(dtype=np.int64)


def present_classes(labels: pd.Series, exclude: str | None = None) -> list[str]:
    seen = set(labels.unique())
    return [c for c in CLASSES if c in seen and c != exclude]


def classification_metrics(y_true, y_pred, classes: list[str]) -> dict:
    from sklearn.metrics import classification_report, confusion_matrix, f1_score

    labels = list(range(len(classes)))
    return {
        "macro_f1": float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)),
        "per_class": classification_report(
            y_true, y_pred, labels=labels, target_names=classes, output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
        "classes": classes,
    }


def save_confusion_png(matrix, classes: list[str], path: Path, title: str) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    m = np.asarray(matrix, dtype=float)
    norm = m / np.maximum(m.sum(axis=1, keepdims=True), 1)
    fig, ax = plt.subplots(figsize=(7, 6))
    ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(classes)), classes, rotation=45, ha="right")
    ax.set_yticks(range(len(classes)), classes)
    for i in range(len(classes)):
        for j in range(len(classes)):
            ax.text(j, i, f"{norm[i, j]:.2f}", ha="center", va="center",
                    color="white" if norm[i, j] > 0.5 else "black", fontsize=8)
    ax.set_xlabel("Prédit")
    ax.set_ylabel("Réel")
    ax.set_title(title)
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=130)
    plt.close(fig)


def save_json(obj, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")


def update_metadata(**sections) -> dict:
    """Met à jour metadata.json du dossier de travail (models/staging/) de façon atomique.

    Le job Flink 2 surveille le champ « version » de models/metadata.json pour recharger
    les modèles à chaud : c'est ml/promote.py qui l'écrit, une fois tout vérifié.
    """
    MODELS.mkdir(parents=True, exist_ok=True)
    path = MODELS / "metadata.json"
    meta = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    meta.update(sections)
    meta["version"] = time.strftime("%Y%m%d-%H%M%S")
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    return meta


def time_per_row(predict, x: np.ndarray, n: int = 1000) -> float:
    """Temps médian d'inférence d'un seul flux, en microsecondes."""
    samples = []
    rows = x[: min(n, len(x))]
    for i in range(len(rows)):
        start = time.perf_counter()
        predict(rows[i : i + 1])
        samples.append(time.perf_counter() - start)
    return float(np.median(samples) * 1e6)
