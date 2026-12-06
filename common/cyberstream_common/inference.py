"""Inférence ONNX du classifieur XGBoost et de l'autoencodeur (job Flink 2).

Le dossier des modèles contient :
  metadata.json   features, classes, transformation, scaler, seuils, fichiers, version
  *.onnx          classifieur et autoencodeur nommés dans metadata.json
                  (classifier.onnx / autoencoder.onnx par défaut)

Rechargement à chaud (EF-18) : toutes les ``reload_s`` secondes, le champ
``version`` de metadata.json est relu ; s'il a changé, les sessions ONNX sont
reconstruites sans redémarrer le job Flink.

Un rechargement est tout ou rien : la nouvelle version est entièrement construite et
vérifiée (fichiers présents, transformation connue, seuils cohérents, dimensions des
modèles égales au nombre de features) avant de remplacer l'ancienne. En cas d'échec,
l'ancienne reste active. ml/promote.py publie d'ailleurs chaque version sous des noms
de fichiers qui lui sont propres, metadata.json en dernier.
"""
from __future__ import annotations

import json
import logging
import math
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Mapping, Optional

from .mitre import technique_for
from .preprocessing import check_transform, preprocess
from .severity import ATTACK_HIGH, ATTACK_LOW, alert_id, ml_alert_type, ml_detector, ml_severity

log = logging.getLogger("cyberstream.inference")


def scorable(features: Mapping[str, float]) -> bool:
    """Le modèle ne note que les flux de durée strictement positive.

    CICFlowMeter donne un débit infini aux flux de durée nulle (un seul paquet, ou paquets
    de même horodatage) et prepare_dataset retire ces lignes : CIC-IDS2017 préparé ne
    contient aucun flux d'un seul paquet. Le modèle n'a donc rien appris sur ces flux.
    Ils restent visibles des règles CEP (R3 compte les ports).
    """
    value = features.get("flow_duration")
    if value is None:
        return True
    try:
        return float(value) > 0
    except (TypeError, ValueError):
        return True


class Detector:
    def __init__(self, models_dir: str, reload_s: float = 30.0):
        self.dir = Path(models_dir)
        self.reload_s = reload_s
        self.ready = False
        self.version: Optional[str] = None
        self._last_check = 0.0
        try:
            self._try_load()
        except Exception:  # noqa: BLE001 - des modèles invalides ne doivent pas empêcher le job de démarrer
            log.exception("modèles de %s invalides : pas d'inférence ML tant qu'ils ne sont pas corrigés", self.dir)

    # ------------------------------------------------------------------ chargement
    def _session(self, ort, path: Path, n_features: int):
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 1  # un slot Flink = un cœur
        opts.inter_op_num_threads = 1
        session = ort.InferenceSession(str(path), opts, providers=["CPUExecutionProvider"])
        shape = session.get_inputs()[0].shape
        width = shape[1] if len(shape) == 2 else None
        if isinstance(width, int) and width != n_features:
            raise ValueError(f"{path.name} attend {width} features, metadata.json en déclare {n_features}")
        return session

    def _try_load(self) -> None:
        self._last_check = time.time()
        meta_path = self.dir / "metadata.json"
        if not meta_path.exists():
            if self.ready:
                log.warning("modèles disparus de %s", self.dir)
            self.ready = False
            return
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        version = str(meta.get("version"))
        if self.ready and version == self.version:
            return
        clf_file = (meta.get("classifier") or {}).get("file", "classifier.onnx")
        if not (self.dir / clf_file).exists():
            if self.ready:
                log.warning("%s absent de %s : version %s ignorée", clf_file, self.dir, version)
            else:
                self.ready = False
            return

        import numpy as np
        import onnxruntime as ort

        # Tout est construit dans « new » puis installé d'un coup : un échec laisse l'ancienne version.
        new = SimpleNamespace()
        new.features = list(meta["features"])
        new.classes = list(meta["classes"])
        new.transform = check_transform(meta.get("transform"))
        new.mean = np.asarray(meta["scaler"]["mean"], dtype=np.float32)
        new.scale = np.asarray(meta["scaler"]["scale"], dtype=np.float32)
        new.scale[new.scale == 0] = 1.0
        if not len(new.mean) == len(new.scale) == len(new.features):
            raise ValueError("scaler et liste des features de tailles différentes")
        decision = meta.get("decision") or {}
        new.attack_low = float(decision.get("attack_low", ATTACK_LOW))
        new.attack_high = float(decision.get("attack_high", ATTACK_HIGH))
        if not 0.0 < new.attack_low <= new.attack_high <= 1.0:
            raise ValueError(f"seuils incohérents : low {new.attack_low}, high {new.attack_high}")
        # Seuils propres à chaque classe d'attaque (ml/calibrate.py) ; à défaut, les seuils globaux.
        new.class_low = {c: float(t) for c, t in (decision.get("class_low") or {}).items()}
        new.class_high = {c: float(t) for c, t in (decision.get("class_high") or {}).items()}
        for c in set(new.class_low) | set(new.class_high):
            lo, hi = new.class_low.get(c, new.attack_low), new.class_high.get(c, new.attack_high)
            if c not in new.classes or c == "Normal" or not 0.0 < lo <= hi <= 1.0:
                raise ValueError(f"seuils de la classe {c} incohérents : low {lo}, high {hi}")
        new.clf = self._session(ort, self.dir / clf_file, len(new.features))
        new.clf_input = new.clf.get_inputs()[0].name
        ae_meta = meta.get("autoencoder") or {}
        ae_path = self.dir / ae_meta.get("file", "autoencoder.onnx")
        if ae_meta and ae_path.exists():
            new.ae = self._session(ort, ae_path, len(new.features))
            new.ae_input = new.ae.get_inputs()[0].name
            new.ae_threshold = float(ae_meta["threshold"])
        else:
            new.ae, new.ae_input, new.ae_threshold = None, None, math.inf

        self.np = np
        self.__dict__.update(vars(new))
        self.version = version
        self.ready = True
        log.info("modèles chargés (version %s, %d features, transformation %s, seuils %.3f / %.3f, "
                 "seuils par classe %s / %s, seuil AE %.4g)", version, len(self.features), self.transform,
                 self.attack_low, self.attack_high, self.class_low, self.class_high, self.ae_threshold)

    def thresholds(self, predicted_class: str) -> tuple[float, float]:
        """Seuils (low, high) appliqués à une prédiction de cette classe."""
        return (self.class_low.get(predicted_class, self.attack_low),
                self.class_high.get(predicted_class, self.attack_high))

    def maybe_reload(self) -> None:
        if time.time() - self._last_check < self.reload_s:
            return
        try:
            self._try_load()
        except Exception:  # noqa: BLE001 - un fichier en cours d'écriture ne doit pas tuer le job
            log.exception("rechargement des modèles impossible, l'ancienne version reste active")

    # ------------------------------------------------------------------ inférence
    def preprocess_matrix(self, raw):
        """Matrice brute (colonnes = self.features) -> entrée des modèles (utilisé aussi par ml/)."""
        return preprocess(raw, self.mean, self.scale, self.transform)

    def vectorize(self, features: Mapping[str, float]):
        row = []
        for name in self.features:
            value = features.get(name, 0.0) if features else 0.0
            try:
                value = float(value)
            except (TypeError, ValueError):
                value = 0.0
            row.append(value if math.isfinite(value) else 0.0)
        return self.preprocess_matrix([row])

    def score(self, features: Mapping[str, float]) -> Optional[dict]:
        self.maybe_reload()
        if not self.ready or not scorable(features):
            return None
        np = self.np
        x = self.vectorize(features)
        outputs = self.clf.run(None, {self.clf_input: x})
        probs = outputs[-1]
        if isinstance(probs, list):  # sortie « zipmap » : liste de dictionnaires
            probs = np.asarray([[p[k] for k in sorted(p)] for p in probs], dtype=np.float32)
        probs = np.asarray(probs)[0]
        idx = int(np.argmax(probs))
        ae_error = 0.0
        if self.ae is not None:
            recon = self.ae.run(None, {self.ae_input: x})[0]
            ae_error = float(np.mean((recon - x) ** 2))
        return {
            "class": self.classes[idx],
            "probability": float(probs[idx]),
            "ae_error": ae_error,
            "anomaly": ae_error > self.ae_threshold,
        }

    def detect(self, event_id: str, features: Mapping[str, float]) -> Optional[dict]:
        """Renvoie une alerte (sans horodatage ni IP) ou None si le flux est jugé normal."""
        result = self.score(features)
        if result is None:
            return None
        cls, p, anomaly = result["class"], result["probability"], result["anomaly"]
        low, high = self.thresholds(cls)
        severity = ml_severity(cls, p, anomaly, low=low, high=high)
        if severity is None:
            return None
        alert_type = ml_alert_type(cls, p, anomaly, low=low)
        technique, name = technique_for(alert_type)
        score = p if alert_type != "Anomaly" else min(
            1.0, result["ae_error"] / (2 * self.ae_threshold) if self.ae_threshold else 1.0)
        return {
            "alert_id": alert_id("ML", event_id),
            "severity": severity,
            "type": alert_type,
            "detector": ml_detector(cls, p, anomaly, low=low),
            "score": round(float(score), 4),
            "technique": technique,
            "technique_name": name,
            **result,
        }
