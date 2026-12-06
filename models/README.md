# models/

Version **publiée** des modèles, lue par le job Flink 2 (montée en lecture seule) et versionnée
avec le dépôt (livrable « modèles ONNX ») :

| Fichier | Contenu |
|---|---|
| `metadata.json` | `version`, `features` (ordre), `classes`, `transform` (`signed_log1p`), `scaler` (mean, scale), seuils de décision calibrés (`decision.attack_low`, `decision.attack_high`), section `autoencoder` (fichier, seuil calibré, seuil p99 du cahier), et les noms des deux fichiers ONNX |
| `classifier-<version>.onnx` | XGBoost 7 classes, entrée `input` [N, n_features] prétraitée |
| `autoencoder-<version>.onnx` | autoencodeur 30-16-8-16-30, entrée et sortie [N, n_features] |

Cycle de vie :
1. Les scripts `ml/train_xgb.py`, `ml/train_autoencoder.py` et `ml/calibrate.py` écrivent dans
   `models/staging/`, que le job ne lit pas. Ce dossier n'est pas versionné.
2. `ml/promote.py` vérifie la version de staging avec le code du job (`Detector`), puis copie
   les fichiers ONNX sous des noms propres à la version. Il écrit `metadata.json` **en dernier**,
   par remplacement atomique. L'ancien `metadata.json` est gardé dans `metadata.previous.json`
   (non versionné) pour revenir en arrière.
3. Le job Flink 2 relit `metadata.json` toutes les 30 s et charge la nouvelle version sans
   redémarrer (EF-18). Une version incohérente (fichier absent, dimensions, transformation ou
   seuils invalides) est refusée, et l'ancienne reste active.
