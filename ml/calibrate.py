"""Calibration des seuils d'alerte ML sur la VALIDATION (P0.2, P1.1).

    python ml/calibrate.py                                    # budgets par défaut
    python ml/calibrate.py --budget-low 0.0005 --budget-high 0.0001 --budget-ae 0.0005

Le cahier des charges fixe des seuils : classifieur 0,6 (alerte low) et 0,9 (high),
autoencodeur au 99e percentile de l'erreur du trafic normal. Mais ce qui compte pour un
SOC, c'est le nombre de FAUSSES ALERTES : 1 % de faux positifs sur 20 flux/s font 720
alertes par heure. On fixe donc un budget de faux positifs, en part des flux Normal de la
validation, sans jamais descendre sous les valeurs du cahier :

    budget-low   alertes du classifieur, toutes gravités     défaut 0,05 %
    budget-high  alertes high / critical du classifieur      défaut 0,01 %
    budget-ae    anomalies de l'autoencodeur (alerte medium) défaut 0,05 %

Seuils PAR CLASSE prédite. Les faux positifs ne se répartissent pas également : sur
CIC-IDS2017, la plupart sont des flux Normal classés DoS avec une probabilité moyenne, alors
que les vrais DoS sont prédits avec une probabilité très haute. Un seuil global assez haut
pour écarter ces faux DoS écarte aussi la plupart des vrais Bot, prédits avec une
probabilité plus modeste. L'algorithme part donc des seuils du cahier et relève, pas à pas,
le seuil de la classe où écarter un faux positif coûte le moins de rappel, mesuré en part
des flux de cette classe. Il s'arrête dès que le budget est tenu.

Pour comparaison, calibration.json donne aussi le meilleur seuil GLOBAL, identique pour
toutes les classes, au même budget. Les seuils sont choisis sur la validation, qui suit
chronologiquement l'entraînement ; ml/evaluate.py les mesure ensuite sur le test.
Sorties : section « decision » et seuil de l'autoencodeur dans models/staging/metadata.json,
reports/ml/calibration.json.
"""
from __future__ import annotations

import argparse
import json
import math
import sys

import numpy as np

from common_ml import MODELS, REPORTS, load_split, save_json, set_seed, update_metadata
from cyberstream_common.inference import Detector
from cyberstream_common.severity import ATTACK_HIGH, ATTACK_LOW
from scoring import batch_scores, decisions, scorable_mask

OUT = REPORTS / "ml"


def above(x: float) -> float:
    """Plus petit multiple de 1e-6 strictement supérieur à x (seuil qui écarte le score x)."""
    return math.ceil(float(x) * 1e6 + 1e-6) / 1e6


def smallest_threshold(scores: np.ndarray, n_normal: int, budget: float, floor: float) -> tuple[float, bool]:
    """Seuil GLOBAL : plus petit t >= floor tel que #{flux normaux de score >= t} <= budget * n_normal.

    scores : probabilités des flux NORMAUX que le classifieur classe en attaque.
    Renvoie (seuil, budget atteignable)."""
    allowed = int(np.floor(budget * n_normal))
    ranked = np.sort(np.asarray(scores, dtype=np.float64)[scores >= floor])[::-1]
    if len(ranked) <= allowed:
        return floor, True
    t = above(ranked[allowed])
    if t > 1.0:
        return 1.0, False
    return max(floor, t), True


def per_class_thresholds(fp_scores: dict, tp_scores: dict, n_true: dict, allowed: int,
                         floor: float) -> tuple[dict, bool]:
    """Seuils PAR CLASSE sous un budget de ``allowed`` faux positifs au total (algorithme glouton).

    fp_scores[c] : probabilités des flux Normal prédits c (faux positifs possibles) ;
    tp_scores[c] : probabilités des vrais flux c prédits c ; n_true[c] : nombre de vrais flux c.
    À chaque pas, on relève le seuil de la classe où écarter le prochain faux positif coûte le
    moins de rappel par faux positif écarté. Renvoie (seuils, budget atteignable)."""
    fp_scores = {c: np.sort(np.asarray(v, dtype=np.float64)) for c, v in fp_scores.items()}
    tp_scores = {c: np.asarray(v, dtype=np.float64) for c, v in tp_scores.items()}
    thr = {c: float(floor) for c in fp_scores}

    def n_fp(c: str, t: float) -> int:
        return int(len(fp_scores[c]) - np.searchsorted(fp_scores[c], t, side="left"))

    def recall(c: str, t: float) -> float:
        return float((tp_scores[c] >= t).sum()) / n_true[c] if n_true.get(c) else 0.0

    total = sum(n_fp(c, t) for c, t in thr.items())
    while total > allowed:
        best = None
        for c, t in thr.items():
            remaining = fp_scores[c][fp_scores[c] >= t]
            if not len(remaining):
                continue
            t_next = above(remaining[0])
            if t_next > 1.0:
                continue
            removed = n_fp(c, t) - n_fp(c, t_next)
            cost = recall(c, t) - recall(c, t_next)
            key = (cost / removed, -removed, c)
            if best is None or key < best[0]:
                best = (key, c, t_next, removed)
        if best is None:
            return thr, False
        _, c, t_next, removed = best
        thr[c] = t_next
        total -= removed
    return thr, True


def rates(labels, dec) -> dict:
    labels = np.asarray(labels)
    alerted = np.asarray([d[0] is not None for d in dec])
    high = np.asarray([d[0] in ("high", "critical") for d in dec])
    out = {}
    for cls in sorted(set(labels)):
        mask = labels == cls
        out[cls] = {"flows": int(mask.sum()), "alert_rate": round(float(alerted[mask].mean()), 5),
                    "high_or_critical": round(float(high[mask].mean()), 5)}
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--budget-low", type=float, default=0.0005)
    ap.add_argument("--budget-high", type=float, default=0.0001)
    ap.add_argument("--budget-ae", type=float, default=0.0005)
    args = ap.parse_args()
    set_seed()

    det = Detector(str(MODELS), reload_s=1e9)
    if not det.ready or det.ae is None:
        sys.exit(f"modèles incomplets dans {MODELS} : lancer train_xgb.py puis train_autoencoder.py")
    ae_meta = json.loads((MODELS / "metadata.json").read_text(encoding="utf-8"))["autoencoder"]
    ae_p99 = float(ae_meta.get("threshold_p99", ae_meta["threshold"]))   # seuil du cahier
    val = load_split("val")
    labels = val["label"].to_numpy()
    pred_idx, prob, err = batch_scores(det, val)
    pred = np.asarray(det.classes)[pred_idx]
    ok = scorable_mask(val)                  # durée nulle : jamais alerté (inference.scorable)
    normal = labels == "Normal"
    n_normal = int(normal.sum())
    attack_classes = [c for c in det.classes if c != "Normal"]

    # --- seuils par classe (déployés)
    fp_scores = {c: prob[ok & normal & (pred == c)] for c in attack_classes}
    tp_scores = {c: prob[ok & (labels == c) & (pred == c)] for c in attack_classes}
    n_true = {c: int((labels == c).sum()) for c in attack_classes}
    class_low, ok_low = per_class_thresholds(fp_scores, tp_scores, n_true,
                                             int(np.floor(args.budget_low * n_normal)), ATTACK_LOW)
    class_high, ok_high = per_class_thresholds(fp_scores, tp_scores, n_true,
                                               int(np.floor(args.budget_high * n_normal)), ATTACK_HIGH)
    class_high = {c: max(class_high[c], class_low[c]) for c in attack_classes}

    # --- seuil global au même budget (comparaison)
    attack_on_normal = prob[ok & normal & (pred != "Normal")]
    g_low, _ = smallest_threshold(attack_on_normal, n_normal, args.budget_low, ATTACK_LOW)
    g_high, _ = smallest_threshold(attack_on_normal, n_normal, args.budget_high, ATTACK_HIGH)
    g_high = max(g_high, g_low)

    # --- autoencodeur
    q = float(np.quantile(err[ok & normal], 1 - args.budget_ae)) if n_normal else ae_p99
    ae_threshold = max(ae_p99, q)
    ae_percentile = round(float((err[ok & normal] <= ae_threshold).mean() * 100), 4)

    variants = {
        "cahier": decisions(det.classes, pred_idx, prob, err, ae_p99, ATTACK_LOW, ATTACK_HIGH, scorable=ok),
        "global": decisions(det.classes, pred_idx, prob, err, ae_threshold, g_low, g_high, scorable=ok),
        "par_classe": decisions(det.classes, pred_idx, prob, err, ae_threshold, ATTACK_LOW, ATTACK_HIGH,
                                class_low, class_high, scorable=ok),
    }
    result = {
        "split": "validation",
        "normal_flows": n_normal,
        "budgets": {"low": args.budget_low, "high": args.budget_high, "autoencoder": args.budget_ae},
        "reachable": {"low": ok_low, "high": ok_high},
        "cahier": {"attack_low": ATTACK_LOW, "attack_high": ATTACK_HIGH, "ae_threshold": ae_p99,
                   "rates": rates(labels, variants["cahier"])},
        "global": {"attack_low": g_low, "attack_high": g_high, "ae_threshold": ae_threshold,
                   "rates": rates(labels, variants["global"])},
        "par_classe": {"class_low": class_low, "class_high": class_high, "ae_threshold": ae_threshold,
                       "ae_percentile": ae_percentile, "rates": rates(labels, variants["par_classe"])},
    }
    OUT.mkdir(parents=True, exist_ok=True)
    save_json(result, OUT / "calibration.json")
    update_metadata(decision={"attack_low": ATTACK_LOW, "attack_high": ATTACK_HIGH,
                              "class_low": class_low, "class_high": class_high,
                              "method": "seuils par classe sous budget de faux positifs (glouton)",
                              "calibrated_on": "validation", "budgets": result["budgets"]},
                    autoencoder={**ae_meta, "threshold": ae_threshold, "percentile": ae_percentile,
                                 "threshold_p99": ae_p99, "calibrated_on": "validation"})

    print("seuils par classe (low / high) : " + ", ".join(
        f"{c} {class_low[c]:.4g}/{class_high[c]:.4g}" for c in attack_classes))
    print(f"seuil global au même budget : {g_low:.4g} / {g_high:.4g} ; autoencodeur {ae_threshold:.5g} "
          f"(p{ae_percentile}, cahier p99 = {ae_p99:.5g})")
    r = {k: result[k]["rates"] for k in ("cahier", "global", "par_classe")}
    print("faux positifs sur la validation : " + " | ".join(
        f"{k} {r[k]['Normal']['alert_rate']:.4%}" for k in r))
    for cls in attack_classes:
        if cls in r["cahier"]:
            print(f"  {cls:11s} alertés : " + " | ".join(f"{k} {r[k][cls]['alert_rate']:.2%}" for k in r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
