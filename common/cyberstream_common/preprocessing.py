"""Prétraitement des features de flux, commun à l'entraînement (ml/) et à l'inférence (Flink).

Une seule implémentation pour les deux : un écart entre le prétraitement de
l'entraînement et celui du job Flink fausserait toutes les prédictions sans la
moindre erreur visible.

    flux brut --(valeurs non finies -> 0)--> --(transformation)--> --(standardisation)--> modèles ONNX

Transformations (champ « transform » de models/metadata.json) :

* ``none``          aucune (modèles entraînés avant son introduction) ;
* ``signed_log1p``  sign(x)·log(1 + |x|). Les features de flux ont des queues très
  lourdes : débits jusqu'à 1e9 octets/s, durées jusqu'à 1,2e8 µs. Sans transformation,
  la moyenne et l'écart-type de la standardisation, puis l'erreur de reconstruction
  de l'autoencodeur, sont dominés par quelques flux extrêmes. La transformation est
  monotone : les arbres de XGBoost y sont pratiquement insensibles, l'autoencodeur en
  bénéficie. Le signe est conservé (CIC-IDS2017 contient des valeurs négatives, par
  exemple Init_Win_bytes = -1 quand la fenêtre est inconnue).

numpy est importé à l'appel : le job de normalisation importe ce paquet sans numpy.
"""
from __future__ import annotations

TRANSFORMS = ("none", "signed_log1p")


def check_transform(kind) -> str:
    kind = kind or "none"
    if kind not in TRANSFORMS:
        raise ValueError(f"transformation inconnue : {kind!r} (attendu : {', '.join(TRANSFORMS)})")
    return kind


def transform(x, kind):
    """Applique la transformation à une matrice numpy (valeurs finies)."""
    import numpy as np

    kind = check_transform(kind)
    if kind == "signed_log1p":
        return (np.sign(x) * np.log1p(np.abs(x))).astype(np.float32)
    return np.asarray(x, dtype=np.float32)


def preprocess(x, mean, scale, kind):
    """Matrice brute (lignes = flux, colonnes = features du modèle) -> entrée des modèles."""
    import numpy as np

    x = np.asarray(x, dtype=np.float32)
    x = np.where(np.isfinite(x), x, np.float32(0.0)).astype(np.float32)
    return ((transform(x, kind) - mean) / scale).astype(np.float32)
