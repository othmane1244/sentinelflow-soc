"""Gravité des alertes (cahier des charges, section 8) et identifiants d'alerte."""
from __future__ import annotations

import hashlib
from typing import Optional

LEVELS = ["low", "medium", "high", "critical"]
_RANK = {name: i for i, name in enumerate(LEVELS)}

# Seuils du cahier des charges. ml/calibrate.py peut les relever (jamais les baisser)
# pour tenir un budget de faux positifs mesuré sur la validation ; les valeurs retenues
# sont dans models/metadata.json (« decision ») et passées par Detector.
ATTACK_HIGH = 0.9
ATTACK_LOW = 0.6


def ml_severity(predicted_class: str, probability: float, anomaly: bool,
                low: float = ATTACK_LOW, high: float = ATTACK_HIGH) -> Optional[str]:
    """Table « Gravité d'une alerte ML » (seuils par défaut : 0,6 et 0,9).

    | Classifieur attaque p >= high et anomalie AE | critical |
    | Classifieur attaque p >= high                | high     |
    | Autoencodeur seul : anomalie                 | medium   |
    | Classifieur attaque low <= p < high          | low      |
    Sinon : pas d'alerte.
    """
    is_attack = predicted_class != "Normal"
    if is_attack and probability >= high:
        return "critical" if anomaly else "high"
    if anomaly:
        return "medium"
    if is_attack and probability >= low:
        return "low"
    return None


def ml_alert_type(predicted_class: str, probability: float, anomaly: bool, low: float = ATTACK_LOW) -> str:
    if predicted_class != "Normal" and probability >= low:
        return predicted_class
    return "Anomaly"


def ml_detector(predicted_class: str, probability: float, anomaly: bool, low: float = ATTACK_LOW) -> str:
    is_attack = predicted_class != "Normal" and probability >= low
    if is_attack and anomaly:
        return "classifier+autoencoder"
    return "classifier" if is_attack else "autoencoder"


def rank(severity: str) -> int:
    return _RANK.get(severity, 0)


def max_severity(a: str, b: str) -> str:
    return a if rank(a) >= rank(b) else b


def bump(severity: str) -> str:
    """Relève la gravité d'un niveau (fusion de deux détecteurs), plafonnée à critical."""
    return LEVELS[min(rank(severity) + 1, len(LEVELS) - 1)]


def alert_id(*parts: object) -> str:
    """Identifiant déterministe : une alerte rejouée après panne garde le même id.

    Même construction que ``MD5(CONCAT(...))`` côté Flink SQL.
    """
    return hashlib.md5("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()
