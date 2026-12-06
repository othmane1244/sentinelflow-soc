# Évaluation de la décision ML déployée

Données : **CIC-IDS2017 (Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv, Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv, Friday-WorkingHours-Morning.pcap_ISCX.csv, Monday-WorkingHours.pcap_ISCX.csv, Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv, Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv, Tuesday-WorkingHours.pcap_ISCX.csv, Wednesday-workingHours.pcap_ISCX.csv)** (307,863 flux de test). Modèles : version `20261206-015107` (models/staging).

Découpage : chronologique par (jour, label d'origine) — train 0.7, validation 0.15, test 0.15, purge 0.01 aux frontières. Transformation : `signed_log1p` puis standardisation (mêmes paramètres que Flink).

Seuils déployés, choisis sur la validation (`calibrate.py`) et mesurés ici sur le test : DoS 0.9131 / 0.9819, DDoS 0.9026 / 0.9507, PortScan 0.619 / 0.9, BruteForce 0.924 / 0.924, WebAttack 0.6 / 0.9, Bot 0.6017 / 0.9 (classifieur, low / high) ; autoencodeur **0.7494**.

Contrôle de cohérence : 300 flux recalculés par `Detector.detect()` (code du job Flink), **0 divergence(s)**.

## 1. Classifieur (ONNX déployé)

Macro-F1 **0.8154**, F1 pondéré 0.9862.

| Classe | Précision | Rappel | F1 | Flux |
|---|---|---|---|---|
| Normal | 0.988 | 0.998 | 0.993 | 260,758 |
| DoS | 0.991 | 0.863 | 0.923 | 27,124 |
| DDoS | 0.996 | 0.997 | 0.996 | 17,922 |
| PortScan | 0.185 | 0.792 | 0.300 | 274 |
| BruteForce | 0.997 | 0.884 | 0.937 | 1,282 |
| WebAttack | 0.969 | 0.924 | 0.946 | 301 |
| Bot | 0.517 | 0.752 | 0.613 | 202 |

Matrice de confusion : `confusion_deployed.png`.

## 2. Décision d'alerte (classifieur + autoencodeur + règles de gravité)

- Faux positifs sur le trafic Normal : **0.090%** des flux, soit 64.8 alertes/heure à 20.0 flux/s (avant la déduplication par minute du job 2).
- Flux d'attaque qui déclenchent une alerte : **87.7%**.
- Précision des alertes (part des flux alertés qui sont de vraies attaques) : **99.4%**.

| Classe réelle | Flux | Alertés | Bon type | Anomalie seule | low / medium / high / critical |
|---|---|---|---|---|---|
| Bot | 202 | 73.8% | 73.8% | 0.0% | 119 / 0 / 30 / 0 |
| BruteForce | 1,282 | 87.3% | 87.2% | 0.0% | 0 / 0 / 1119 / 0 |
| DDoS | 17,922 | 99.6% | 99.6% | 0.0% | 14 / 0 / 17832 / 0 |
| DoS | 27,124 | 80.0% | 76.6% | 0.1% | 3816 / 18 / 17856 / 3 |
| Normal | 260,758 | 0.1% | — | — | 106 / 81 / 56 / 0 |
| PortScan | 274 | 80.7% | 79.2% | 0.4% | 1 / 1 / 219 / 0 |
| WebAttack | 301 | 92.7% | 92.4% | 0.0% | 5 / 0 / 274 / 0 |

### Détection par sous-type d'attaque (label d'origine)

| Label d'origine | Famille | Flux de test | Alertés | Bon type |
|---|---|---|---|---|
| Bot | Bot | 202 | 73.8% | 73.8% |
| DDoS | DDoS | 17,922 | 99.6% | 99.6% |
| DoS GoldenEye | DoS | 1,440 | 99.8% | 99.8% |
| DoS Hulk | DoS | 24,199 | 78.6% | 74.9% |
| DoS Slowhttptest | DoS | 732 | 98.5% | 96.6% |
| DoS slowloris | DoS | 753 | 69.7% | 69.7% |
| FTP-Patator | BruteForce | 831 | 97.5% | 97.4% |
| PortScan | PortScan | 274 | 80.7% | 79.2% |
| SSH-Patator | BruteForce | 451 | 68.5% | 68.5% |
| Web Attack  Brute Force | WebAttack | 206 | 95.2% | 94.7% |
| Web Attack  Sql Injection | WebAttack | 3 | 33.3% | 33.3% |
| Web Attack  XSS | WebAttack | 92 | 89.1% | 89.1% |

### Seuils du cahier, seuil global calibré, seuils par classe (même test)

| Seuils | FP Normal | Alertes/heure (20 flux/s) | Attaques alertées | Précision des alertes | Bot | BruteForce | DDoS | DoS | PortScan | WebAttack |
|---|---|---|---|---|---|---|---|---|---|---|
| cahier (0,6 / 0,9 / p99) | 0.620% | 446.4 | 92.9% | 96.4% | 73.8% | 88.3% | 99.6% | 89.0% | 81.0% | 92.7% |
| seuil global calibré | 0.090% | 64.8 | 89.4% | 99.4% | 30.7% | 87.9% | 99.6% | 83.2% | 80.7% | 91.4% |
| seuils par classe (déployés) | 0.090% | 64.8 | 87.7% | 99.4% | 73.8% | 87.3% | 99.6% | 80.0% | 80.7% | 92.7% |

### Ce que voit l'analyste : fenêtres (IP source, minute) avec au moins une alerte

Le job 2 émet au plus une alerte ML par IP, type, détecteur, gravité et minute : une attaque est vue dès qu'un de ses flux de la minute est alerté.

| Seuils | Fenêtres Normal avec fausse alerte | Bot (168) | BruteForce (19) | DDoS (4) | DoS (21) | PortScan (8) | WebAttack (12) |
|---|---|---|---|---|---|---|---|
| cahier (0,6 / 0,9 / p99) | 5.00% sur 21,787 | 82% | 95% | 100% | 86% | 88% | 100% |
| seuil global calibré | 0.74% sur 21,787 | 36% | 95% | 100% | 76% | 75% | 100% |
| seuils par classe (déployés) | 0.76% sur 21,787 | 82% | 95% | 100% | 67% | 75% | 100% |

## 3. Autoencodeur

AUC **0.9191**. Seuil déployé 0.7494 : 0.031% de faux positifs, 0.1% des attaques signalées.

| Seuil (percentile Normal) | FP attendus | FP mesurés (test) | Attaques signalées |
|---|---|---|---|
| p95.0 | 5.00% | 4.46% | 54.3% |
| p97.5 | 2.50% | 1.63% | 21.8% |
| p99.0 | 1.00% | 0.53% | 3.2% |
| p99.5 | 0.50% | 0.45% | 2.8% |
| p99.9 | 0.10% | 0.06% | 0.1% |

Rappel par famille au seuil déployé : Bot 0.0%, BruteForce 0.0%, DDoS 0.0%, DoS 0.1%, PortScan 0.4%, WebAttack 0.0%.

## 4. Attaque jamais vue (« zéro-day »)

- Bot retiré de l'entraînement du classifieur : 100.0% de ses flux classés Normal ; l'autoencodeur (qui n'a vu que du Normal) en signale 0.0%.
