"""Évaluation par lots avec exactement le prétraitement, les modèles et les règles du job Flink.

Utilisé par ml/calibrate.py (validation) et ml/evaluate.py (test). Le Detector charge les
mêmes fichiers que Flink ; Detector.preprocess_matrix applique la même transformation et
la même standardisation ; la décision passe par les mêmes fonctions de severity.py.
"""
from __future__ import annotations

import numpy as np

from cyberstream_common.severity import ml_alert_type, ml_detector, ml_severity


def batch_scores(det, df, chunk: int = 20_000) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Classe prédite (indice), probabilité de cette classe et erreur de l'autoencodeur."""
    x = det.preprocess_matrix(df[det.features].to_numpy(dtype=np.float32))
    probs_all, errors = [], []
    for start in range(0, len(x), chunk):
        part = x[start:start + chunk]
        probs = det.clf.run(None, {det.clf_input: part})[-1]
        if isinstance(probs, list):          # sortie « zipmap »
            probs = np.asarray([[p[k] for k in sorted(p)] for p in probs], dtype=np.float32)
        probs_all.append(np.asarray(probs))
        if det.ae is not None:
            recon = det.ae.run(None, {det.ae_input: part})[0]
            errors.append(np.mean((recon - part) ** 2, axis=1))
    if not probs_all:
        return np.zeros(0, dtype=int), np.zeros(0), np.zeros(0)
    probs = np.concatenate(probs_all)
    err = np.concatenate(errors) if errors else np.zeros(len(x))
    return probs.argmax(axis=1), probs.max(axis=1), err


def scorable_mask(df) -> np.ndarray:
    """Flux que Detector accepte de noter (inference.scorable) : durée strictement positive."""
    if "flow_duration" not in df:
        return np.ones(len(df), dtype=bool)
    return df["flow_duration"].to_numpy(dtype=np.float64) > 0


def decisions(classes, pred_idx, prob, err, ae_threshold: float, low: float, high: float,
              class_low: dict | None = None, class_high: dict | None = None,
              scorable: np.ndarray | None = None) -> list[tuple]:
    """(gravité, type, détecteur) par flux, ou (None, None, None) : la table de severity.py,
    avec les seuils propres à la classe prédite s'il y en a (comme Detector.thresholds).
    Un flux hors de scorable n'est jamais alerté (comme Detector.score)."""
    class_low, class_high = class_low or {}, class_high or {}
    out = []
    for i in range(len(pred_idx)):
        if scorable is not None and not scorable[i]:
            out.append((None, None, None))
            continue
        cls, p, anomaly = classes[pred_idx[i]], float(prob[i]), bool(err[i] > ae_threshold)
        lo, hi = class_low.get(cls, low), class_high.get(cls, high)
        sev = ml_severity(cls, p, anomaly, low=lo, high=hi)
        out.append((sev, ml_alert_type(cls, p, anomaly, low=lo) if sev else None,
                    ml_detector(cls, p, anomaly, low=lo) if sev else None))
    return out
