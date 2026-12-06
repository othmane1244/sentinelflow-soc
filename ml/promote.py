"""Publie les modèles de models/staging/ dans models/, lu par le job Flink 2.

    python ml/promote.py            # vérifie puis publie
    python ml/promote.py --check    # vérifie seulement

1. Vérification avec le code de Flink (Detector) : chargement, transformation, seuils,
   dimensions des modèles, puis une décision sur 200 flux de validation.
2. Copie des fichiers ONNX sous des noms propres à la version (classifier-<version>.onnx) :
   le job ne peut jamais associer le classifieur d'une version et l'autoencodeur d'une autre.
3. metadata.json écrit EN DERNIER, par remplacement atomique : le job recharge à chaud
   (champ « version ») dans les 30 s. L'ancien est gardé dans metadata.previous.json
   (retour arrière : le recopier sur metadata.json).
4. Ménage : les fichiers des 3 dernières versions sont gardés.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys

from common_ml import LIVE_MODELS, MODELS, load_split
from cyberstream_common.inference import Detector

KEEP = 3


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="vérifier sans publier")
    args = ap.parse_args()

    det = Detector(str(MODELS), reload_s=1e9)
    if not det.ready:
        sys.exit(f"{MODELS} : modèles absents ou invalides (voir les messages ci-dessus)")
    if det.ae is None:
        sys.exit(f"{MODELS} : autoencodeur absent")
    sample = load_split("val").sample(200, random_state=0)
    alerts = sum(det.detect(f"promote-{i}", {f: float(row[f]) for f in det.features}) is not None
                 for i, row in sample.iterrows())
    print(f"version {det.version} vérifiée : {len(det.features)} features, transformation {det.transform}, "
          f"seuils {det.attack_low} / {det.attack_high}, par classe {det.class_low or '-'}, "
          f"seuil AE {det.ae_threshold:.5g}, "
          f"{alerts}/200 flux de validation alertés")
    if args.check:
        return 0

    meta = json.loads((MODELS / "metadata.json").read_text(encoding="utf-8"))
    version = meta["version"]
    for key, stem in (("classifier", "classifier"), ("autoencoder", "autoencoder")):
        src = MODELS / meta[key].get("file", f"{stem}.onnx")
        dst_name = f"{stem}-{version}.onnx"
        shutil.copyfile(src, LIVE_MODELS / dst_name)
        meta[key] = {**meta[key], "file": dst_name}

    live_meta = LIVE_MODELS / "metadata.json"
    if live_meta.exists():
        shutil.copyfile(live_meta, LIVE_MODELS / "metadata.previous.json")
    tmp = LIVE_MODELS / "metadata.json.tmp"
    tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, live_meta)

    live = Detector(str(LIVE_MODELS), reload_s=1e9)
    if not live.ready or live.version != version:
        sys.exit("la version publiée ne se recharge pas : restaurer metadata.previous.json")
    for stem in ("classifier", "autoencoder"):
        files = sorted(LIVE_MODELS.glob(f"{stem}-*.onnx"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in files[KEEP:]:
            old.unlink()
    print(f"publiée dans {LIVE_MODELS} : version {version} (le job Flink 2 la charge dans les 30 s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
