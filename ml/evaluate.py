"""Évaluation de la DÉCISION déployée (P0.1, P0.2, P1.1), pas seulement du modèle brut.

    python ml/evaluate.py                       # modèles de models/staging/ (avant promote.py)
    python ml/evaluate.py --live                # modèles publiés dans models/ (lus par Flink)
    python ml/evaluate.py --flows-per-s 20      # débit de trafic normal pour les FP / heure

Ce que fait Flink pour chaque flux : modèles ONNX (classifieur + autoencodeur), même
transformation et standardisation (Detector.preprocess_matrix), puis règles de gravité de
cyberstream_common.severity avec les seuils de metadata.json. On évalue exactement cette
chaîne, sur le jeu de TEST : la dernière tranche chronologique de chaque (jour, label), que
ni l'entraînement ni la calibration des seuils (sur la validation) n'ont vue.

1. Classifieur ONNX : précision, rappel, F1 par classe, matrice de confusion.
2. Décision d'alerte : part des flux de chaque classe qui déclenchent une alerte, avec le
   bon type ou non, et gravité. Pour le trafic Normal : faux positifs, aussi en alertes
   par heure au débit donné.
   Comparaison : seuils du cahier (0,6 / 0,9 / p99) contre seuils calibrés (ml/calibrate.py).
3. Autoencodeur : AUC, taux de faux positifs et rappel au seuil déployé, balayage des
   percentiles possibles (95 à 99,9), rappel par famille d'attaque, stabilité du seuil
   (le p99 de la validation doit donner environ 1 % de FP sur le test).
4. Contrôle de cohérence : sur un échantillon, la décision calculée par lots est comparée
   à Detector.detect(), le code exact du job Flink. Toute divergence fait échouer le script.

Sorties : reports/ml/evaluation.json, reports/ml/evaluation.md, et les figures
reports/ml/confusion_deployed.png, reports/ml/ae_threshold_sweep.png.
"""
from __future__ import annotations

import argparse
import json
import sys
import time

import numpy as np

from common_ml import LIVE_MODELS, MODELS, REPORTS, ROOT, load_split, save_confusion_png, save_json, set_seed
from cyberstream_common.inference import Detector
from cyberstream_common.severity import ATTACK_HIGH, ATTACK_LOW
from scoring import batch_scores, decisions, scorable_mask

OUT = REPORTS / "ml"
PERCENTILES = (95.0, 97.5, 99.0, 99.5, 99.9)


def cross_check(det: Detector, df, batch, n: int = 300) -> dict:
    rng = np.random.default_rng(0)
    idx = rng.choice(len(df), size=min(n, len(df)), replace=False)
    mismatches = []
    for i in idx:
        row = df.iloc[int(i)]
        alert = det.detect(f"eval-{i}", {f: float(row[f]) for f in det.features})
        live = (alert["severity"], alert["type"], alert["detector"]) if alert else (None, None, None)
        if live != batch[int(i)]:
            mismatches.append({"row": int(i), "batch": batch[int(i)], "detector": live})
    return {"checked": len(idx), "mismatches": mismatches}


def classifier_metrics(y_true, y_pred, classes) -> dict:
    from sklearn.metrics import classification_report, confusion_matrix, f1_score

    labels = list(range(len(classes)))
    report = classification_report(y_true, y_pred, labels=labels, target_names=classes, output_dict=True,
                                   zero_division=0)
    return {
        "macro_f1": float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)),
        "per_class": {c: {k: round(float(report[c][k]), 4) for k in ("precision", "recall", "f1-score")}
                      | {"support": int(report[c]["support"])} for c in classes},
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
    }


def decision_metrics(labels, dec, flows_per_s: float) -> dict:
    per_class = {}
    for cls in sorted(set(labels)):
        mask = labels == cls
        rows = [d for d, m in zip(dec, mask) if m]
        n = len(rows)
        alerted = [d for d in rows if d[0]]
        sev = {s: sum(1 for d in alerted if d[0] == s) for s in ("low", "medium", "high", "critical")}
        entry = {"flows": n, "alert_rate": round(len(alerted) / n, 4) if n else None,
                 "severity": sev}
        if cls != "Normal":
            entry["right_type_rate"] = round(sum(1 for d in alerted if d[1] == cls) / n, 4) if n else None
            entry["anomaly_only_rate"] = round(sum(1 for d in alerted if d[1] == "Anomaly") / n, 4) if n else None
        per_class[cls] = entry
    normal = per_class.get("Normal", {})
    fp_rate = normal.get("alert_rate") or 0.0
    attacks = [c for c in per_class if c != "Normal"]
    att_flows = sum(per_class[c]["flows"] for c in attacks)
    att_alerted = sum(per_class[c]["alert_rate"] * per_class[c]["flows"] for c in attacks)
    alerted = np.asarray([d[0] is not None for d in dec])
    is_attack = np.asarray(labels) != "Normal"
    return {
        "per_class": per_class,
        "alert_precision": round(float((alerted & is_attack).sum() / alerted.sum()), 4) if alerted.any() else None,
        "normal_false_alert_rate": fp_rate,
        "normal_false_alerts_per_hour": round(fp_rate * flows_per_s * 3600, 1),
        "normal_false_alerts_per_hour_after_dedup_note":
            "le job 2 ne garde qu'une alerte par (IP, type, détecteur, gravité, minute) : "
            "le nombre réellement affiché est plafonné par le nombre d'IP normales actives",
        "attack_detection_rate": round(att_alerted / att_flows, 4) if att_flows else None,
        "flows_per_s_assumed": flows_per_s,
    }


def window_detection(test, labels, dec) -> dict:
    """Ce que voit l'analyste : le job 2 émet au plus une alerte par (IP, type, détecteur,
    gravité, minute). On mesure donc, par classe, la part des fenêtres (IP source, minute)
    d'attaque qui reçoivent au moins une alerte ; pour Normal, la part des fenêtres d'un
    hôte légitime qui reçoivent une fausse alerte."""
    import pandas as pd

    if "src_ip" not in test or "time" not in test:
        return {}
    df = pd.DataFrame({"label": labels, "ip": test["src_ip"].to_numpy(),
                       "minute": test["time"].dt.floor("min").to_numpy(),
                       "alerted": np.asarray([d[0] is not None for d in dec])})
    g = df.groupby(["label", "ip", "minute"])["alerted"].any().groupby(level=0).agg(["mean", "size"])
    return {cls: {"windows": int(r["size"]), "with_alert": round(float(r["mean"]), 4)} for cls, r in g.iterrows()}


def raw_label_rates(raw, labels, dec) -> dict:
    """Part des flux alertés par sous-type d'attaque (label d'origine de CIC-IDS2017)."""
    alerted = np.asarray([d[0] is not None for d in dec])
    right = np.asarray([d[1] for d in dec], dtype=object) == np.asarray(labels, dtype=object)
    out = {}
    for name in sorted(set(raw)):
        mask = raw == name
        fam = str(labels[mask][0])
        if fam == "Normal":
            continue
        out[name] = {"family": fam, "flows": int(mask.sum()), "alert_rate": round(float(alerted[mask].mean()), 4),
                     "right_type_rate": round(float((alerted & right)[mask].mean()), 4)}
    return out


def ae_metrics(labels, err, err_val_normal, threshold) -> dict:
    from sklearn.metrics import roc_auc_score

    is_attack = labels != "Normal"
    sweep = []
    for pct in PERCENTILES:
        thr = float(np.percentile(err_val_normal, pct))
        flagged = err > thr
        sweep.append({
            "percentile": pct, "threshold": round(thr, 6),
            "fpr_test": round(float(flagged[~is_attack].mean()), 5),
            "expected_fpr": round(1 - pct / 100, 5),
            "recall_attacks": round(float(flagged[is_attack].mean()), 4) if is_attack.any() else None,
            "recall_by_family": {c: round(float(flagged[labels == c].mean()), 4)
                                 for c in sorted(set(labels)) if c != "Normal"},
        })
    flagged = err > threshold
    return {
        "auc": round(float(roc_auc_score(is_attack, err)), 4) if is_attack.any() and (~is_attack).any() else None,
        "deployed_threshold": threshold,
        "fpr_at_deployed": round(float(flagged[~is_attack].mean()), 5),
        "recall_at_deployed": round(float(flagged[is_attack].mean()), 4) if is_attack.any() else None,
        "recall_by_family_at_deployed": {c: round(float(flagged[labels == c].mean()), 4)
                                         for c in sorted(set(labels)) if c != "Normal"},
        "sweep": sweep,
    }


def sweep_png(sweep: list[dict], path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(7, 4))
    pct = [s["percentile"] for s in sweep]
    ax.plot(pct, [s["fpr_test"] * 100 for s in sweep], "o-", label="faux positifs sur Normal (%)")
    ax.plot(pct, [(s["recall_attacks"] or 0) * 100 for s in sweep], "s-", label="attaques signalées (%)")
    ax.set_xlabel("percentile de l'erreur Normal (validation) choisi comme seuil")
    ax.set_ylabel("%")
    ax.set_title("Autoencodeur : compromis du seuil")
    ax.grid(alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def holdout_reports() -> dict:
    found = {}
    for path in sorted(REPORTS.glob("xgboost_holdout_*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        found[data.get("holdout", {}).get("class", path.stem)] = data.get("holdout")
    return found


def markdown(result: dict) -> str:
    clf, dec, ae = result["classifier"], result["decision"], result["autoencoder"]
    lines = [
        "# Évaluation de la décision ML déployée",
        "",
        f"Données : **{result['dataset']}** ({result['test_rows']:,} flux de test). "
        f"Modèles : version `{result['models_version']}` ({result['models_dir']}).",
        "",
        f"Découpage : {result['split'].get('method', '?')} — train {result['split'].get('train')}, "
        f"validation {result['split'].get('val')}, test {result['split'].get('test')}, purge "
        f"{result['split'].get('purge')} aux frontières. Transformation : `{result['transform']}` "
        "puis standardisation (mêmes paramètres que Flink).",
        "",
        "Seuils déployés, choisis sur la validation (`calibrate.py`) et mesurés ici sur le test : "
        + (", ".join(f"{c} {result['thresholds']['class_low'][c]:.4g} / "
                     f"{result['thresholds']['class_high'].get(c, result['thresholds']['attack_high']):.4g}"
                     for c in result["thresholds"]["class_low"])
           if result["thresholds"].get("class_low") else
           f"{result['thresholds']['attack_low']} / {result['thresholds']['attack_high']}")
        + f" (classifieur, low / high) ; autoencodeur **{result['thresholds']['ae_threshold']:.4g}**.",
        "",
    ]
    if result["synthetic"]:
        lines += ["> **Jeu synthétique.** Ces chiffres valident la chaîne d'évaluation, pas la qualité de "
                  "détection. Relancer après `prepare_dataset.py` sur CIC-IDS2017.", ""]
    lines += [
        f"Contrôle de cohérence : {result['cross_check']['checked']} flux recalculés par `Detector.detect()` "
        f"(code du job Flink), **{len(result['cross_check']['mismatches'])} divergence(s)**.",
        "",
        "## 1. Classifieur (ONNX déployé)",
        "",
        f"Macro-F1 **{clf['macro_f1']:.4f}**, F1 pondéré {clf['weighted_f1']:.4f}.",
        "",
        "| Classe | Précision | Rappel | F1 | Flux |",
        "|---|---|---|---|---|",
    ]
    for cls, m in clf["per_class"].items():
        lines.append(f"| {cls} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1-score']:.3f} | {m['support']:,} |")
    lines += ["", "Matrice de confusion : `confusion_deployed.png`.", "",
              "## 2. Décision d'alerte (classifieur + autoencodeur + règles de gravité)", "",
              f"- Faux positifs sur le trafic Normal : **{dec['normal_false_alert_rate']:.3%}** des flux, "
              f"soit {dec['normal_false_alerts_per_hour']:,} alertes/heure à {dec['flows_per_s_assumed']} flux/s "
              "(avant la déduplication par minute du job 2).",
              f"- Flux d'attaque qui déclenchent une alerte : **{dec['attack_detection_rate']:.1%}**.",
              f"- Précision des alertes (part des flux alertés qui sont de vraies attaques) : "
              f"**{dec['alert_precision']:.1%}**." if dec.get("alert_precision") is not None else "", "",
              "| Classe réelle | Flux | Alertés | Bon type | Anomalie seule | low / medium / high / critical |",
              "|---|---|---|---|---|---|"]
    for cls, m in dec["per_class"].items():
        sev = m["severity"]
        right = f"{m['right_type_rate']:.1%}" if "right_type_rate" in m else "—"
        anom = f"{m['anomaly_only_rate']:.1%}" if "anomaly_only_rate" in m else "—"
        lines.append(f"| {cls} | {m['flows']:,} | {m['alert_rate']:.1%} | {right} | {anom} | "
                     f"{sev['low']} / {sev['medium']} / {sev['high']} / {sev['critical']} |")
    lines += ["", "### Détection par sous-type d'attaque (label d'origine)", "",
              "| Label d'origine | Famille | Flux de test | Alertés | Bon type |", "|---|---|---|---|---|"]
    for name, r in result["raw_labels"].items():
        lines.append(f"| {name} | {r['family']} | {r['flows']:,} | {r['alert_rate']:.1%} | {r['right_type_rate']:.1%} |")
    cmp = result["thresholds_comparison"]
    classes_att = [c for c in next(iter(cmp.values()))["alert_rate_by_class"] if c != "Normal"]
    lines += ["", "### Seuils du cahier, seuil global calibré, seuils par classe (même test)", "",
              "| Seuils | FP Normal | Alertes/heure (20 flux/s) | Attaques alertées | Précision des alertes | "
              + " | ".join(classes_att) + " |",
              "|---|---|---|---|---|" + "---|" * len(classes_att)]
    for name, c in cmp.items():
        lines.append(f"| {name} | {c['normal_false_alert_rate']:.3%} | {c['normal_false_alerts_per_hour']:,} | "
                     f"{c['attack_detection_rate']:.1%} | {c['alert_precision']:.1%} | "
                     + " | ".join(f"{c['alert_rate_by_class'].get(k, 0):.1%}" for k in classes_att) + " |")
    first = next(iter(cmp.values()))["windows"]
    if first:
        lines += ["", "### Ce que voit l'analyste : fenêtres (IP source, minute) avec au moins une alerte", "",
                  "Le job 2 émet au plus une alerte ML par IP, type, détecteur, gravité et minute : une attaque "
                  "est vue dès qu'un de ses flux de la minute est alerté.", "",
                  "| Seuils | Fenêtres Normal avec fausse alerte | " + " | ".join(
                      f"{k} ({first[k]['windows']})" for k in first if k != "Normal") + " |",
                  "|---|---|" + "---|" * (len(first) - 1)]
        for name, c in cmp.items():
            w = c["windows"]
            lines.append(f"| {name} | {w['Normal']['with_alert']:.2%} sur {w['Normal']['windows']:,} | "
                         + " | ".join(f"{w[k]['with_alert']:.0%}" for k in w if k != "Normal") + " |")
    lines += ["", "## 3. Autoencodeur", "",
              f"AUC **{ae['auc']}**. Seuil déployé {ae['deployed_threshold']:.4f} : "
              f"{ae['fpr_at_deployed']:.3%} de faux positifs, {ae['recall_at_deployed']:.1%} des attaques signalées.",
              "", "| Seuil (percentile Normal) | FP attendus | FP mesurés (test) | Attaques signalées |",
              "|---|---|---|---|"]
    for s in ae["sweep"]:
        lines.append(f"| p{s['percentile']} | {s['expected_fpr']:.2%} | {s['fpr_test']:.2%} | "
                     f"{(s['recall_attacks'] or 0):.1%} |")
    lines += ["", "Rappel par famille au seuil déployé : " + ", ".join(
        f"{c} {r:.1%}" for c, r in ae["recall_by_family_at_deployed"].items()) + ".", ""]
    if result["holdout"]:
        lines += ["## 4. Attaque jamais vue (« zéro-day »)", ""]
        for cls, h in result["holdout"].items():
            ae_recall = ae["recall_by_family_at_deployed"].get(cls)
            lines.append(f"- {cls} retiré de l'entraînement du classifieur : {h['predicted_normal']:.1%} de ses flux "
                         f"classés Normal ; l'autoencodeur (qui n'a vu que du Normal) en signale "
                         f"{ae_recall:.1%}." if ae_recall is not None else f"- {cls} : {h}")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--flows-per-s", type=float, default=20.0, help="débit de trafic normal (FP par heure)")
    ap.add_argument("--max-rows", type=int, default=0, help="sous-échantillon du test (0 = tout)")
    ap.add_argument("--live", action="store_true", help="évaluer models/ (publié) au lieu de models/staging/")
    args = ap.parse_args()
    set_seed()

    models_dir = LIVE_MODELS if args.live else MODELS
    det = Detector(str(models_dir), reload_s=1e9)
    if not det.ready:
        sys.exit(f"modèles absents de {models_dir} : lancer train_xgb.py et train_autoencoder.py")
    meta = json.loads((models_dir / "metadata.json").read_text(encoding="utf-8"))
    ae_p99 = float((meta.get("autoencoder") or {}).get("threshold_p99", det.ae_threshold))
    test, val = load_split("test"), load_split("val")
    if args.max_rows and len(test) > args.max_rows:
        test = test.sample(args.max_rows, random_state=0)
    labels = test["label"].to_numpy()
    summary = json.loads((REPORTS / "dataset_summary.json").read_text(encoding="utf-8")) \
        if (REPORTS / "dataset_summary.json").exists() else {}
    files = summary.get("files", [])
    synthetic = any("synthetic" in f for f in files) or not files

    t0 = time.time()
    pred_idx, prob, err = batch_scores(det, test)
    _, _, err_val = batch_scores(det, val[val["label"] == "Normal"])
    ok = scorable_mask(test)                 # durée nulle : jamais alerté (inference.scorable)
    batch = decisions(det.classes, pred_idx, prob, err, det.ae_threshold, det.attack_low, det.attack_high,
                      det.class_low, det.class_high, scorable=ok)
    check = cross_check(det, test, batch)
    if check["mismatches"]:
        print(json.dumps(check["mismatches"][:5], indent=2))
        sys.exit("L'évaluation par lots diverge de Detector.detect() : résultats non fiables")

    known = np.isin(labels, det.classes)
    index = {c: i for i, c in enumerate(det.classes)}
    y_true = np.asarray([index[c] for c in labels[known]])
    clf = classifier_metrics(y_true, pred_idx[known], det.classes)
    calib_path = OUT / "calibration.json"
    calib = json.loads(calib_path.read_text(encoding="utf-8")) if calib_path.exists() else {}
    variants = {"cahier (0,6 / 0,9 / p99)": (ATTACK_LOW, ATTACK_HIGH, ae_p99, None, None, None)}
    if "global" in calib:
        g = calib["global"]
        variants["seuil global calibré"] = (g["attack_low"], g["attack_high"], g["ae_threshold"], None, None, None)
    variants["seuils par classe (déployés)"] = (det.attack_low, det.attack_high, det.ae_threshold,
                                                det.class_low, det.class_high, batch)
    comparison = {}
    for name, (low, high, thr, c_low, c_high, dec) in variants.items():
        if dec is None:
            dec = decisions(det.classes, pred_idx, prob, err, thr, low, high, c_low, c_high, scorable=ok)
        m = decision_metrics(labels, dec, args.flows_per_s)
        windows = window_detection(test, labels, dec)
        comparison[name] = {"windows": windows, "attack_low": low, "attack_high": high, "class_low": c_low or {},
                            "class_high": c_high or {}, "ae_threshold": thr,
                            "normal_false_alert_rate": m["normal_false_alert_rate"],
                            "normal_false_alerts_per_hour": m["normal_false_alerts_per_hour"],
                            "attack_detection_rate": m["attack_detection_rate"],
                            "alert_precision": m["alert_precision"],
                            "alert_rate_by_class": {c: v["alert_rate"] for c, v in m["per_class"].items()}}
    result = {
        "dataset": "jeu synthétique (ml/make_synthetic.py)" if synthetic else "CIC-IDS2017 (" + ", ".join(files) + ")",
        "synthetic": synthetic,
        "test_rows": int(len(test)),
        "models_version": det.version,
        "models_dir": models_dir.resolve().relative_to(ROOT).as_posix(),
        "split": summary.get("split", {}),
        "transform": det.transform,
        "thresholds": {"attack_low": det.attack_low, "attack_high": det.attack_high,
                       "class_low": det.class_low, "class_high": det.class_high,
                       "ae_threshold": det.ae_threshold, "ae_threshold_p99": ae_p99},
        "thresholds_comparison": comparison,
        "raw_labels": raw_label_rates(test["raw_label"].to_numpy(), labels, batch) if "raw_label" in test else {},
        "seconds": round(time.time() - t0, 1),
        "cross_check": check,
        "classifier": clf,
        "decision": decision_metrics(labels, batch, args.flows_per_s),
        "autoencoder": ae_metrics(labels, err, err_val, det.ae_threshold),
        "holdout": holdout_reports(),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    save_json(result, OUT / "evaluation.json")
    save_confusion_png(clf["confusion_matrix"], det.classes, OUT / "confusion_deployed.png",
                       f"Classifieur déployé — macro-F1 {clf['macro_f1']:.3f}")
    sweep_png(result["autoencoder"]["sweep"], OUT / "ae_threshold_sweep.png")
    (OUT / "evaluation.md").write_text(markdown(result), encoding="utf-8")
    print(markdown(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
