# Évaluation de la décision ML déployée

Données : **CIC-IDS2017 (Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv, Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv, Friday-WorkingHours-Morning.pcap_ISCX.csv, Monday-WorkingHours.pcap_ISCX.csv, Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv, Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv, Tuesday-WorkingHours.pcap_ISCX.csv, Wednesday-workingHours.pcap_ISCX.csv)** (307,863 flux de test). Modèles : version `20261206-012023` (models/staging).

Découpage : chronologique par (jour, label d'origine) — train 0.7, validation 0.15, test 0.15, purge 0.01 aux frontières. Transformation : `signed_log1p` puis standardisation (mêmes paramètres que Flink).

Seuils déployés, choisis sur la validation (`calibrate.py`) et mesurés ici sur le test : DoS 0.9632 / 0.9834, DDoS 0.8774 / 0.9632, PortScan 0.7589 / 0.9, BruteForce 0.9229 / 0.9229, WebAttack 0.6 / 0.9, Bot 0.6 / 0.9 (classifieur, low / high) ; autoencodeur **0.6339**.

Contrôle de cohérence : 300 flux recalculés par `Detector.detect()` (code du job Flink), **0 divergence(s)**.

## 1. Classifieur (ONNX déployé)

Macro-F1 **0.8247**, F1 pondéré 0.9863.

| Classe | Précision | Rappel | F1 | Flux |
|---|---|---|---|---|
| Normal | 0.989 | 0.998 | 0.993 | 260,758 |
| DoS | 0.992 | 0.865 | 0.924 | 27,124 |
| DDoS | 0.996 | 0.997 | 0.997 | 17,922 |
| PortScan | 0.187 | 0.792 | 0.303 | 274 |
| BruteForce | 0.997 | 0.886 | 0.939 | 1,282 |
| WebAttack | 0.969 | 0.924 | 0.946 | 301 |
| Bot | 0.523 | 0.941 | 0.673 | 202 |

Matrice de confusion : `confusion_deployed.png`.

## 2. Décision d'alerte (classifieur + autoencodeur + règles de gravité)

- Faux positifs sur le trafic Normal : **0.120%** des flux, soit 86.4 alertes/heure à 20.0 flux/s (avant la déduplication par minute du job 2).
- Flux d'attaque qui déclenchent une alerte : **84.2%**.
- Précision des alertes (part des flux alertés qui sont de vraies attaques) : **99.2%**.

| Classe réelle | Flux | Alertés | Bon type | Anomalie seule | low / medium / high / critical |
|---|---|---|---|---|---|
| Bot | 202 | 91.1% | 91.1% | 0.0% | 148 / 0 / 36 / 0 |
| BruteForce | 1,282 | 87.8% | 87.8% | 0.0% | 0 / 0 / 1126 / 0 |
| DDoS | 17,922 | 99.6% | 99.6% | 0.0% | 28 / 0 / 17822 / 0 |
| DoS | 27,124 | 73.7% | 70.3% | 0.3% | 2741 / 80 / 12730 / 4431 |
| Normal | 260,758 | 0.1% | — | — | 137 / 157 / 19 / 0 |
| PortScan | 274 | 80.7% | 79.2% | 0.4% | 1 / 1 / 219 / 0 |
| WebAttack | 301 | 92.7% | 92.4% | 0.0% | 4 / 0 / 275 / 0 |

### Détection par sous-type d'attaque (label d'origine)

| Label d'origine | Famille | Flux de test | Alertés | Bon type |
|---|---|---|---|---|
| Bot | Bot | 202 | 91.1% | 91.1% |
| DDoS | DDoS | 17,922 | 99.6% | 99.6% |
| DoS GoldenEye | DoS | 1,440 | 99.6% | 99.6% |
| DoS Hulk | DoS | 24,199 | 71.9% | 68.1% |
| DoS Slowhttptest | DoS | 732 | 91.0% | 90.6% |
| DoS slowloris | DoS | 753 | 64.5% | 64.5% |
| FTP-Patator | BruteForce | 831 | 97.8% | 97.7% |
| PortScan | PortScan | 274 | 80.7% | 79.2% |
| SSH-Patator | BruteForce | 451 | 69.4% | 69.4% |
| Web Attack  Brute Force | WebAttack | 206 | 95.2% | 94.7% |
| Web Attack  Sql Injection | WebAttack | 3 | 33.3% | 33.3% |
| Web Attack  XSS | WebAttack | 92 | 89.1% | 89.1% |

### Seuils du cahier, seuil global calibré, seuils par classe (même test)

| Seuils | FP Normal | Alertes/heure (20 flux/s) | Attaques alertées | Précision des alertes | Bot | BruteForce | DDoS | DoS | PortScan | WebAttack |
|---|---|---|---|---|---|---|---|---|---|---|
| cahier (0,6 / 0,9 / p99) | 1.300% | 936.0 | 93.1% | 92.8% | 91.1% | 88.6% | 99.7% | 89.1% | 81.8% | 92.7% |
| seuil global calibré | 0.120% | 86.4 | 89.3% | 99.3% | 33.7% | 87.8% | 99.6% | 83.1% | 80.7% | 91.4% |
| seuils par classe (déployés) | 0.120% | 86.4 | 84.2% | 99.2% | 91.1% | 87.8% | 99.6% | 73.7% | 80.7% | 92.7% |

### Ce que voit l'analyste : fenêtres (IP source, minute) avec au moins une alerte

Le job 2 émet au plus une alerte ML par IP, type, détecteur, gravité et minute : une attaque est vue dès qu'un de ses flux de la minute est alerté.

| Seuils | Fenêtres Normal avec fausse alerte | Bot (168) | BruteForce (19) | DDoS (4) | DoS (21) | PortScan (8) | WebAttack (12) |
|---|---|---|---|---|---|---|---|
| cahier (0,6 / 0,9 / p99) | 7.40% sur 21,787 | 95% | 95% | 100% | 76% | 88% | 100% |
| seuil global calibré | 1.02% sur 21,787 | 39% | 95% | 100% | 71% | 75% | 100% |
| seuils par classe (déployés) | 1.04% sur 21,787 | 95% | 95% | 100% | 62% | 75% | 100% |

## 3. Autoencodeur

AUC **0.9412**. Seuil déployé 0.6339 : 0.060% de faux positifs, 9.6% des attaques signalées.

| Seuil (percentile Normal) | FP attendus | FP mesurés (test) | Attaques signalées |
|---|---|---|---|
| p95.0 | 5.00% | 4.17% | 67.9% |
| p97.5 | 2.50% | 2.49% | 45.2% |
| p99.0 | 1.00% | 1.20% | 28.0% |
| p99.5 | 0.50% | 0.56% | 15.1% |
| p99.9 | 0.10% | 0.11% | 9.7% |

Rappel par famille au seuil déployé : Bot 0.0%, BruteForce 0.0%, DDoS 0.0%, DoS 16.6%, PortScan 0.4%, WebAttack 0.0%.

## 4. Attaque jamais vue (« zéro-day »)

- Bot retiré de l'entraînement du classifieur : 100.0% de ses flux classés Normal ; l'autoencodeur (qui n'a vu que du Normal) en signale 0.0%.
