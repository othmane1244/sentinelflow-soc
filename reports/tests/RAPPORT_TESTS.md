# CyberStream AI — Rapport de tests (unitaires, intégration, performance, stress)

Campagne du 5 décembre 2026, stack complète en local : Docker Desktop sous Windows 11, 19 conteneurs, profils `storage`, `monitoring` et `lab`.
Chaque chiffre de ce rapport renvoie à un fichier de preuve de `reports/tests/`.

> **Modèles ML.** Les campagnes du 5 décembre (sections 1 à 8) ont été menées avec des modèles entraînés sur un jeu
> **synthétique** : elles mesurent la **chaîne** (ingestion → Flink → ONNX → alertes → API → console), pas la qualité
> de détection. Le 6 décembre, les modèles ont été ré-entraînés et évalués sur le **vrai CIC-IDS2017** (section 9.1),
> puis validés en direct dans la stack (rejeu étiqueté : 210/210).
> Le même jour, le flowmeter du labo a été aligné sur le CICFlowMeter du dataset (bug n° 21). Les modèles ont été
> ré-entraînés sans les features non reproductibles (version `20261206-015107`) : la section 9.1 donne ces chiffres.

## 1. Synthèse

| Campagne | Résultat | Preuve |
|---|---|---|
| Tests unitaires | **123 tests, 0 échec** (répartis sur les images api, ml et flowmeter, 6 décembre) ; couverture 70 % (image api, 5 décembre) | `unit_api_image.txt`, `unit_ml_image.txt`, `unit_flowmeter_image.txt`, `unit_host.txt` |
| Intégration bout en bout (injection Kafka) | **13/13 vérifications × 5 exécutions** (R1–R6, EF-05/06/07/12, API) | `integration_run1..5.json/.log` |
| Intégration labo réel (hydra, nmap, sqlmap, ab) | Détections R1, R2, R3, R5, R6 et ML ; R3 à **10,3 s** sur vrai nmap (30 s avant correctif) | `lab_attacks.log`, `lab_latency_portscan.json`, `lab_latency_dos.json` |
| Performance T4 (1 000 msg/s, 60 s) | **0 perte, 0 doublon**, latence alerte p95 **0,45 s** / p99 1,2 s | `load_1000eps.json`, `docker_stats_1000eps.txt` |
| Stress (montée en charge) | **0 perte jusqu'à 7 657 msg/s**, latence alerte p99 ≤ 1,9 s ; point de rupture non atteint (le générateur sature avant) | `load_{2000,4000,8000}eps.json`, `docker_stats_*.txt` |
| Panne TaskManager sous charge (T7) | **0 perte** (120 000/120 000 uniques), reprise complète en **34 s**, 11 249 doublons rejoués neutralisés par `event_id` | `load_failover.json`, `failover.log` |
| Panne JobManager (non prévue) | Jobs **perdus** (pas de HA), mais **0 perte** après resoumission (reprise sur les offsets) | `failover_recovery_count.json` |
| Volume d'alertes ML (après correctif n° 11) | 1 000 msg/s : **29 505 → 5 863** alertes, **au plus 1** par (IP, type, détecteur, gravité, minute), 0 R4 parasite (2 297 avant) ; DoS `ab` réel : **1 097 → 11** | `load_1000eps_ml_dedup.json`, `lab_latency_dos_after_dedup.json` |
| R4 sur preuves fiables (`test_r4_filter.py`) | **2/5 avant → 5/5 après** : plus de R4 `critical` bâti sur des erreurs du classifieur | `r4_filter_before.json`, `r4_filter.json` |
| Intégration après correctifs n° 11 et 12 | **13/13** | `integration_after_ml_dedup.txt` |
| Intégration après correctifs n° 24 et 25 | **14/14**, dont un cas nouveau : 80 restes de connexions ne déclenchent pas R3 | `integration_after_r3_fix.txt` |

| **Priorités P0–P2 (section 9)** | ML évalué (chaîne), reprise TM/JM **0 perte, 0 désordre**, statuts persistants (API **et** Kafka recréés), faux positifs web **4/5 → 0/5**, latence console p95 **≤ 0,19 s** jusqu'à 5 000 lignes/s, blocage approuvé **7/7** | section 9 |

**Bugs trouvés et corrigés pendant la campagne : 12.** Ils sont détaillés en section 6. Plusieurs étaient bloquants : sans eux, le pipeline ne démarrait pas, ou bien le flux réseau réel n'arrivait jamais.

## 2. Tests unitaires

Dernière exécution le 6 décembre 2026 : **123 tests**.

| Image | Python | Exécutés | Ignorés (dépendance absente) | Résultat |
|---|---|---|---|---|
| `cyberstream/api` | 3.11.9 | 96 | 27 | OK |
| `cyberstream/ml` | 3.11.9 | 90 | 33 | OK |
| `cyberstream/flowmeter` | 3.11.9 | 71 | 52 | OK |

Chacun des 123 tests passe dans au moins une image. Les 4 tests ignorés à la fois par `api` et
par `ml` portent sur la capture par cicflowmeter : export des flux inactifs, features alignées sur
le dataset, fin de flux sur le premier FIN et marqueur `first_pkt_ack`. Ils passent dans `flowmeter`.

- **Couverture (image api) : 70 %.** Elle est de 91 % sur `parsers.py`, 97 % sur `incidents.py` et `stats.py`, 100 % sur `signatures.py`.
  `main.py` est à 60 % : les consommateurs Kafka ne tournent pas en test unitaire, ils sont couverts par l'intégration.
- **Inférence ONNX :** classifieur + autoencodeur en **17 µs par flux**, sur des modèles ONNX construits à la main (`test_inference.py`).
- **Tests ajoutés le 6 décembre (faux positif R3 et explications, bugs n° 24 et 25) :**
  - `test_services.py` : le marqueur `first_pkt_ack` vaut 0 pour une sonde SYN, et 1 pour un flux qui commence par un SYN-ACK ou par le FIN d'une connexion déjà vue (vrai cicflowmeter, paquets scapy). Il traverse la normalisation sans entrer dans les features du modèle ;
  - `test_p2.py` : l'explication d'un incident nomme l'IP source pour R3, R4 et R6, sans « None », et la cible dans les actions recommandées ;
  - `tests/integration/test_pipeline.py` : 80 restes de connexions (`first_pkt_ack = 1`) vers 80 ports ne déclenchent pas R3, alors que le scan de la même série le déclenche.
- **Tests ajoutés le 6 décembre (compteur d'incidents de la console, bug n° 22) :**
  - `test_incidents.py` : `counts()` compte tous les incidents ouverts, au-delà des 200 que renvoie la liste ;
  - `test_api.py` : avec 205 incidents ouverts, le snapshot de la WebSocket envoie 200 incidents, et ses statistiques en annoncent 205, comme `/api/stats`.
- **Tests ajoutés le 6 décembre (labo aligné sur le dataset, bug n° 21) :**
  - `test_cic_java.py` (7 tests, bibliothèque standard seule). Les valeurs attendues sont celles de flux PortScan réels de CIC-IDS2017 (charge utile avec bourrage, en-têtes TCP, premier paquet compté deux fois). S'y ajoutent les conventions Java (écart-type d'échantillon, IAT, `down_up_ratio` entier, active/idle à 5 s), le redécoupage des super-paquets TSO/GRO et UDP ;
  - `test_services.py` : features exportées par le vrai cicflowmeter à partir de paquets scapy, et fin de flux sur le premier FIN ;
  - `test_inference.py` : un flux de durée nulle n'est pas noté.
- **Tests ajoutés le 6 décembre (ML sur CIC-IDS2017) :**
  - `test_inference.py` : transformation log identique à l'entraînement, seuils lus dans `metadata.json`, fichiers ONNX nommés par version, version incohérente refusée (dimensions, transformation ou seuils) avec l'ancienne qui reste active ;
  - `test_ml_prepare.py` : horodatages sur 12 h sans AM/PM, découpage chronologique sans fuite, flux contradictoires, choix d'un seuil sous un budget de faux positifs ;
  - `test_common.py` : gravité avec des seuils calibrés.
- **Tests ajoutés pendant la campagne :**
  - endpoints REST et WebSocket (`test_api.py`) ;
  - compteurs exacts au-delà de 200 000 alertes ;
  - mémoire de dédoublonnage bornée ;
  - export des flux inactifs par cicflowmeter.

## 3. Intégration

### 3.1 Injection contrôlée (`tests/integration/test_pipeline.py`)

Chaque série utilise ses propres IP (`10.99.<n>.x`). Le script consomme `alerts`, `events-normalized`, `dead-letter` et `ip-features` dès le départ, puis interroge l'API.

| Règle | Exéc. 1 | 2 | 3 | 4 | 5 | Objectif < 5 s |
|---|---|---|---|---|---|---|
| R1 BruteForce | 3,26 | 3,03 | 2,63 | 3,15 | 2,13 | ✅ |
| R2 AccountCompromise | 3,36 | 3,08 | 2,53 | 3,25 | 2,03 | ✅ |
| R3 PortScan | 2,96 | 4,49 | 2,49 | 3,06 | 6,15 | ⚠️ 1 dépassement sur 5 |
| R4 ScanThenExploit | 1,00 | 0,13 | 0,18 | 0,36 | 0,26 | ✅ |
| R5 WebAttack | 0,30 | 0,15 | 0,15 | 0,10 | 0,18 | ✅ |
| R6 DoS | 5,45 | 3,78 | 4,75 | 3,76 | 5,28 | ⚠️ 2 dépassements sur 5 |

Les exécutions 1 à 3 précèdent le correctif `ONE_PHASE` (bug n° 6), les exécutions 4 et 5 le suivent.

Toutes les exécutions valident aussi :
- **EF-05 :** 26 événements sur 26 normalisés, schéma respecté ;
- **EF-06 :** 2 messages illisibles en dead-letter, avec la cause ;
- **EF-07 :** `auth_failed = 25`, ratio 0,96 ;
- **EF-12 :** R1 et R2 regroupées en un incident `critical` ;
- 5 incidents visibles dans l'API.

R3 et R6 utilisent des fenêtres HOP de pas 5 s et 2 s, avec un watermark de 2 s. Leur latence dépend du calage de l'attaque dans la fenêtre : entre 2 et 7 s pour R3.

### 3.2 Attaques réelles du labo

- **Force brute SSH (hydra, 38 mots de passe) :**
  - R1 BruteForce, puis R2 AccountCompromise en `critical` ;
  - incident 172.30.0.66 en `critical` (`lab_incidents.txt`).
- **SQLi et XSS :** 131 alertes R5.
- **Scan nmap SYN, mesuré étape par étape** (`lab_latency_portscan.json`) :

  | Étape | Temps depuis le lancement du scan |
  |---|---|
  | `raw-netflow` | 5,9 s, dont 3 s d'attente d'inactivité du flux |
  | `events-normalized` | 6,1 s |
  | Alerte ML | 6,7 s |
  | Alerte R3 | **10,3 s** (30,0 s avant le correctif n° 6) |

- **DoS HTTP (`ab`, 5 000 requêtes à 4 159 req/s)** (`lab_latency_dos.json`) :
  - R6 en **4,1 s** ;
  - ML en 4,8 à 5,0 s ;
  - **1 097 alertes** pour cette seule attaque, dont une R4 `critical` à tort.
- **Même DoS après le correctif n° 11** (`lab_latency_dos_after_dedup.json`, 5 186 req/s) :
  - **11 alertes** : 6 ML (une par type et par minute) et 5 fenêtres R6 ;
  - aucune R4 ;
  - première alerte ML à 5,35 s et R6 à 5,7 s, du même ordre qu'avant.

## 4. Performance — T4 (`load_1000eps.json`)

Charge injectée : 1 000 flux/s pendant 60 s, sur 250 IP, avec les features réelles de `replay.parquet`.

| Mesure | Valeur |
|---|---|
| Messages produits / normalisés uniques | 60 000 / 60 000 (**0 % de perte**, 0 doublon) |
| Débit de sortie stable | 1 002 msg/s |
| Latence événement p50 / p95 / p99 / max | 0,16 / 0,25 / 1,03 / 1,13 s |
| Latence alerte p50 / p95 / p99 / max | 0,27 / 0,45 / 1,22 / 1,78 s |
| File d'attente max / vidange après injection | 600 messages / 0 s |
| TaskManager / Elasticsearch / Kafka | 81 % CPU, 2,1 Gio / 19 % CPU, 1,7 Gio / 24 % CPU, 0,66 Gio |

**Même test après dédoublonnage des alertes ML** (`load_1000eps_ml_dedup.json`) :

| Mesure | Avant | Après |
|---|---|---|
| Alertes pour 60 000 flux | 29 505 | **5 863** |
| Alertes pour 1 000 événements | 492 | **98** |
| Alertes ML par (IP, type, détecteur, gravité, minute), au maximum | non mesuré (une par flux) | **1** |
| R4 `ScanThenExploit` (aucune attaque réelle) | 2 297 | **0** |
| Perte / doublons | 0 % / 0 | 0 % / 0 |
| Latence alerte p50 / p95 / p99 | 0,27 / 0,45 / 1,22 s | 0,30 / 0,51 / 0,63 s |

Ce jeu est un pire cas : chacune des 250 IP reçoit au hasard des flux de toutes les classes.
Il reste donc environ 6 alertes par IP et par minute, alors qu'une attaque réelle n'en produit que quelques-unes (11 pour le DoS du labo).

## 5. Stress

### 5.1 Montée en charge (`stress.log`)

| Cible (msg/s) | Entrée réelle | Perte | Latence événement p95 / p99 | Latence alerte p95 / p99 / max | File max | CPU TaskManager |
|---|---|---|---|---|---|---|
| 1 000 | 1 000 | 0 % | 0,25 / 1,03 s | 0,45 / 1,22 / 1,78 s | 600 | 81 % |
| 2 000 | 2 000 | 0 % | 0,29 / 0,71 s | 0,51 / 1,17 / 1,78 s | 1 000 | 150 % |
| 4 000 | 4 000 | 0 % | 0,36 / 1,13 s | 0,54 / 1,27 / 1,99 s | 3 075 | 192 % |
| 8 000 | **7 657** | 0 % | 0,53 / 1,17 s | 0,73 / 1,84 / 2,37 s | 3 428 | 507 % |

Le **point de rupture n'est pas atteint**. À 8 000 msg/s, c'est le générateur Python mono-producteur qui plafonne à 7 657 msg/s, pas Flink.

En revanche, la mémoire du TaskManager atteint **78 % de 3 Gio** et Elasticsearch **84 % de 2 Gio**. Ce sont les prochaines limites.

### 5.2 Panne d'un TaskManager sous charge — T7

Le test injecte 1 000 msg/s pendant 120 s, tue le TaskManager (`docker kill`) à t = 40 s, puis le relance avec `docker compose start`.

| Mesure | Valeur |
|---|---|
| Détection de la panne → jobs en RESTARTING | ~13 s |
| Panne → 3 jobs RUNNING avec toutes leurs tâches | **34 s** (redémarrage à délai fixe de 10 s) |
| Interruption de sortie | ~30 s |
| File max puis rattrapage | 29 284 messages, vidés **0,5 s** après la fin de l'injection |
| Perte | **0 %** (120 000 / 120 000 `event_id` uniques) |
| Doublons rejoués (at-least-once) | 11 249, neutralisés par `event_id` déterministe et `alert_id` |
| Latence pendant la panne : événement max / alerte max | 30 s / 61 s |

### 5.3 Panne du JobManager (constat non prévu)

Au premier essai de T7, `docker compose up -d` a recréé **aussi** le JobManager. Résultat : **les 3 jobs ont disparu**, et `flink-submit` ne relance rien.

Après resoumission manuelle, les sources reprennent sur les offsets validés au dernier checkpoint :
- 120 000 événements uniques sur 120 000, **0 perte** ;
- 17 700 doublons rejoués (`failover_recovery_count.json`).

**Conclusion :** les données sont protégées, la disponibilité ne l'est pas. Voir les recommandations.

### 5.4 Checkpoints (`flink_checkpoints.txt`)

30 checkpoints réussis par job, durée moyenne de 10 à 16 ms (maximum 148 ms).
L'état du job CEP pèse 1,7 Mio, celui de detect 83 Kio.

## 6. Bugs trouvés par les tests (tous corrigés et retestés)

| # | Symptôme observé | Cause | Correctif |
|---|---|---|---|
| 1 | Le job de normalisation refuse de démarrer (`Encountered "normalize"`) | `NORMALIZE` est un mot réservé de Calcite | Fonction renommée `parse_raw` |
| 2 | Job en boucle de redémarrage : `No module named 'cyberstream_common'` | Le pip 22 d'Ubuntu 22.04 installe un paquet `UNKNOWN` vide | Fichier `.pth` dans l'image Flink, vérifié au build |
| 3 | R4 ne se déclenche jamais (12/13 au premier test) | `MATCH_RECOGNIZE` en temps-événement sur `alerts` : il attend une alerte postérieure de plus de 10 s | R4 en `PROCTIME()` → 0,13 à 1,0 s |
| 4 | **Aucun flux réseau réel** (`flows.csv` vide) | scapy 2.8 appelle `process()`, cicflowmeter 0.1.9 n'implémente que `on_packet_received()` | `scapy==2.5.0` épinglé, plus un pont `process` → `on_packet_received` |
| 5 | Flux exportés au mieux 240 s après l'attaque | cicflowmeter n'écrit un flux qu'après 240 s d'inactivité, et seulement si un paquet déclenche le ramasse-miettes | Inactivité de 3 s, flux longs exportés à 30 s, ramasse-miettes chaque seconde |
| 6 | R3 à **30 s** sur vrai nmap, 4 fenêtres sur 6 perdues | Agrégation de fenêtre en 2 phases : la pré-agrégation locale reste bloquée dans la sous-tâche source dont les partitions se taisent | `table.optimizer.agg-phase-strategy = ONE_PHASE` → 10,3 s |
| 7 | Flux réels écartés comme tardifs | Flux horodatés à leur début, mais connus seulement à leur fin | Horodatage à l'export, début conservé dans `flow_start` |
| 8 | Export XGBoost → ONNX : `Expected an int, got a boolean` | protobuf 7 non épinglé, incompatible avec onnx 1.16 | `protobuf==4.25.3` |
| 9 | API à **367 Mio sur 384** après le stress (risque d'OOM) | Ensemble `alert_ids` sans borne par incident, et file de 200 000 tuples gardant les chaînes JSON de chaque alerte | LRU de 100 000 identifiants, compteurs par minute, chaînes internées → **165 Mio** |
| 10 | « Alertes dernière heure » bloqué à 200 000 | `deque(maxlen=200_000)` | Compteurs exacts (551 734 constatés) |
| 11 | **Avalanche d'alertes ML** (29 505 pour 60 000 flux, 1 097 pour un `ab`) et **R4 `critical` à tort** (2 297 au test de charge) | Une alerte par flux classé ; R4 acceptait n'importe quelle alerte PortScan puis WebAttack, y compris deux erreurs du classifieur | Déduplication Flink `ROW_NUMBER` sur le temps de traitement : 1re alerte par (IP, type, détecteur, gravité, minute), émise tout de suite, état borné par TTL de 3 min. R4 n'accepte plus qu'une exploitation signée (R5) et un scan R3 ou ML ≥ 0,9 (`R4_ML_MIN_SCORE`) |
| 12 | Indexeur en boucle de redémarrage et **API muette mais « ok »** après le test R4 | Un producteur a écrit des lots compressés en lz4 dans `alerts` ; aiokafka n'avait pas le codec. Dans l'API, l'exception tuait la tâche de consommation sans arrêter le processus | `aiokafka[lz4,snappy,zstd]`. Tâches de fond supervisées et relancées ; `/api/health` répond **503 `degraded`** avec l'erreur |

S'y ajoutent trois défauts **des scripts de test**, corrigés aussi :
- la latence était mesurée après une pause de 8 s ;
- `up -d` recréait le JobManager au lieu de seulement relancer le TaskManager.
- `lab_latency.py` pouvait lire le marqueur de lancement encore vide (`ValueError`) : il attend maintenant un contenu lisible.

Et une amélioration d'usage : un filtre `?ip=` sur `/api/incidents`, parce qu'après le stress test les incidents d'une IP précise n'apparaissaient plus dans le top 1 000.

## 7. Points faibles restants et recommandations

1. **Qualité des alertes ML.** *Traité le 6 décembre (9.1)* : modèles ré-entraînés sur CIC-IDS2017, seuils par classe calibrés, 0,12 % de faux positifs.
   → Restent les limites de 9.10 : PortScan peu précis, attaque jamais vue non détectée.
   → La déduplication est en temps de traitement et par minute calendaire. Une attaque à cheval sur deux minutes donne donc deux alertes, et une très longue attaque une alerte par minute. L'API les regroupe ensuite en un seul incident.
2. **Pas de haute disponibilité du JobManager.** *Atténué (section 9.3)* : le service `flink-watchdog` resoumet en ~60 s un job disparu depuis son dernier checkpoint, sans doublon (verrou), et le JobManager est arrêté par SIGKILL pour que ses checkpoints survivent.
   → Pour la production : HA Flink (ZooKeeper ou Kubernetes), qui reprend sans resoumission.
3. **Latence de R3 et R6 entre 2 et 7 s.** Elle vient du pas des fenêtres HOP (5 s et 2 s) et du watermark de 2 s.
   → Pas d'1 s pour R3, ou déclenchement anticipé (`table.exec.emit.early-fire`).
   → Pour le flux réseau, le plancher est l'attente d'inactivité de 3 s (`FLOW_IDLE_S`). La baisser découpe davantage les connexions.
4. **Watermarks liés au trafic.** Si **tout** trafic cesse, les fenêtres ne se ferment plus. Le labo y échappe grâce au générateur bénin.
   → Un émetteur de « battements » par partition rendrait cela indépendant du trafic.
5. **Mémoire proche des limites** à 7 600 msg/s : TaskManager à 78 % de 3 Gio, Elasticsearch à 84 % de 2 Gio. Les augmenter avant une démonstration longue.
6. **Image ml avec PyTorch** (`ML_WITH_TORCH=1`) depuis le 6 décembre. L'autoencodeur et le MLP de comparaison sont entraînés avec PyTorch, puis exportés en ONNX. L'entraînement tourne sur processeur, en moins de 2 min par modèle ; un GPU n'apporterait presque rien à cette taille de données.

## 9. Priorités P0–P2 (campagne du 5 décembre, soir)

### 9.1 P0.1 · P0.2 · P1.1 — Évaluation ML sur CIC-IDS2017 (6 décembre, `reports/ml/`)

**Méthode** (`ml/prepare_dataset.py`) :
- 2 830 696 flux lus, 2 198 955 uniques, 7 classes ;
- découpage **chronologique** par (jour, label d'origine), 70/15/15, avec une purge de 1 % aux frontières ;
- 511 flux contradictoires retirés de l'entraînement ;
- 9 features non reproductibles par le labo exclues (`features.NOT_REPRODUCIBLE`) : fenêtres TCP initiales et drapeaux TCP ;
- flux de durée nulle non notés : le dataset n'en contient aucun ;
- transformation log signée puis standardisation, avec le même code dans Flink ;
- seuils **par classe** calibrés sur la validation sous un budget de faux positifs (`ml/calibrate.py`) ;
- évaluation sur le test (`ml/evaluate.py`), que ni l'entraînement ni la calibration n'ont vu.

| Mesure (test, 307 863 flux) | Résultat | Preuve |
|---|---|---|
| Cohérence évaluation par lots / `Detector.detect()` (code du job) | **0 divergence** sur 300 flux | `evaluation.json` |
| Classifieur XGBoost | macro-F1 **0,815**, F1 pondéré 0,986 ; F1 de 0,30 (PortScan) à 0,996 (DDoS) | `evaluation.md`, `confusion_deployed.png` |
| Décision, seuils du cahier (0,6 / 0,9 / p99) | 0,62 % de faux positifs, soit 446 alertes/h à 20 flux/s ; 92,9 % des flux d'attaque alertés | `evaluation.md` |
| Décision, **seuils par classe (déployés)** | **0,090 %** de faux positifs (65 alertes/h), précision des alertes **99,4 %**, 87,7 % des flux d'attaque alertés ; fenêtres « hôte légitime × minute » avec fausse alerte : **5,0 % → 0,76 %** | `evaluation.md` |
| Seuil global au même budget | même taux de faux positifs, mais Bot tombe à 31 %, contre 74 % avec les seuils par classe | `calibration.json`, `evaluation.md` |
| Découpage aléatoire au lieu de chronologique | macro-F1 0,944 : **+0,13 de score illusoire** | `split_comparison.md` |
| Ablation des features non reproductibles | avec `init_bwd_win_byts` : 0,744 ; sans les features de fenêtre TCP : 0,825 ; sans non plus les drapeaux TCP (déployé) : **0,815** | `ablation/` |
| Références | MLP 0,750, Random Forest 0,602 | `../model_comparison.md` |
| Autoencodeur | AUC 0,919. Au p99 : 0,53 % de faux positifs, 3,2 % des attaques signalées ; au seuil calibré : 0,031 % de faux positifs | `evaluation.md`, `ae_threshold_sweep.png` |
| Attaque jamais vue (Bot retiré de l'entraînement) | XGBoost : 100 % classés Normal ; autoencodeur : **0 %** au p99 (94,6 % avec l'artefact) | `../xgboost_holdout_Bot.json`, `../autoencoder.json` |
| **Rejeu étiqueté dans la stack** (`test_ml_replay.py`) | **210/210** décisions de Flink identiques à l'évaluation hors ligne, une IP par flux | `ml_replay.md` |
| **Labo réel** (`scenario_full.sh`, flowmeter aligné) | scan nmap : **73/73** flux complets classés PortScan, alerte high **6 s avant R3** (0/114 avant l'alignement) ; injections sqlmap et force brute hydra classées Normal (R5, R1 et R2 les détectent) ; plus aucune fausse anomalie de l'autoencodeur | `lab_demo_ml.json` (bug n° 21) |

**Constats :**
- La calibration par classe divise les fausses alertes par 7 sans sacrifier les classes rares.
- Le résultat « zéro-day » du premier essai (94,6 % de Bot signalés par l'autoencodeur) reposait sur un artefact du jeu de données, que l'ablation a mis au jour.
- Avec des features honnêtes, ni T5 (macro-F1 ≥ 0,95) ni T6 (rappel ≥ 0,80 sur l'attaque jamais vue) ne sont atteints. Ces chiffres sont conservés tels quels.

### 9.2 P0.3 — Pas de boucle `alerts` → CEP

`test_r4_filter.py` : **7/8 → 8/8** (`r4_loop_before.json`, `r4_filter.json`).

R4 ne lit plus que les types PortScan et WebAttack. Ses propres alertes (ScanThenExploit) ne peuvent donc plus le redéclencher. Il garde au plus une alerte par IP et par tranche de 10 min.

### 9.3 P0.4 — Reprise, déduplication, ordre (`recovery_*.log`, `load_recovery_*.json`)

Le test injecte 150 000 événements. Pendant l'injection, il tue le composant (`docker kill`) puis le relance. Une sonde vérifie que l'état de R2 (échecs SSH accumulés avant la panne) est restauré.

| Panne | Perte | Reprise | Désordre par IP | Doublons ES | État R2 restauré |
|---|---|---|---|---|---|
| TaskManager | **0 %** | 32 s | **0** | **0** | oui (R2 en 4,1 s) |
| JobManager | **0 %** | 67 s | **0** | **0** | oui (R2 en 3,9 s) |

Les doublons rejoués dans Kafka (at-least-once) sont neutralisés par l'`event_id` (Elasticsearch) et l'`alert_id` (API). Le désordre mesuré au premier essai (34 violations) venait du producteur de test non idempotent (acks=1, réessais). Il a disparu avec un producteur idempotent.

### 9.4 P0.5 — Persistance des statuts

| Scénario | Résultat | Preuve |
|---|---|---|
| Redémarrage de l'API | **2/2** statuts et historiques retrouvés | `status_persistence.json` (1re campagne) |
| Recréation du conteneur **Kafka** + redémarrage de l'API | **2/2**, 3 changements relus, 0 orphelin | `status_persistence_kafka_recreate.json` |

### 9.5 P1.3 — Faux positifs et attaques non reconnues (`detection_coverage*.md`)

| | Avant | Après correctif des signatures |
|---|---|---|
| Requêtes web légitimes alertées (A3) | **4/5** | **0/5** |
| Évasions de signature non détectées (B3, B4, B7, B8) | 4/4 | **0/4** |
| Force brute distribuée (B2, 10 IP × 5 échecs) | campagne « compte » détectée | idem |
| Angles morts restants | — | B9–B11 (juste sous les seuils R3 / R6), B12 (agent sqlmap sur requête anodine) |
| Faux positifs ML (6 000 flux Normal rejoués) | 217 (3,6 %) | 205 (3,4 %) : modèle synthétique |
| Idem avec les modèles CIC-IDS2017 et seuils par classe (6 déc., série 185) | — | **5** (0,08 %) : 3 Anomaly, 1 WebAttack, 1 PortScan |
| Idem, modèles déployés sans drapeaux TCP et labo aligné (6 déc., série 18) | — | **7** (0,12 %) : 3 DoS, 2 DDoS, 1 PortScan, 1 Bot |

Le trafic du labo bénin a donné 28 alertes ML au 1er passage, puis 0 aux 2e, 3e et 4e (modèles CIC-IDS2017, puis labo aligné). Ce chiffre dépend de ce que fait le générateur pendant la fenêtre d'observation. Les alertes sont comptées après la déduplication du job 2. Les scénarios A3 et B donnent les mêmes verdicts qu'au 2e passage.

### 9.6 P1.4 — Protection de l'API et de la console

- **Tests** : 9 tests `SecurityTest` passent. Ils couvrent :
  - jeton requis ;
  - jetons forgés ou expirés refusés ;
  - lecteur bloqué en écriture (403) ;
  - verrouillage après 5 échecs ;
  - WebSocket sans jeton refusée ;
  - en-têtes de sécurité ;
  - validation des entrées ;
  - CORS.
- **Vérifié sur la stack** :
  - `/api/incidents` sans jeton → 401 ;
  - `/docs` via la console → 404 ;
  - CSP et `X-Frame-Options: DENY` présents ;
  - ports publiés sur 127.0.0.1 uniquement.

### 9.7 P1.5 — Latence de bout en bout (`e2e_latency*.md`)

Mesure du chemin complet : ligne de journal brute dans Kafka → normalisation → R5 → `alerts` → API → **WebSocket d'une console authentifiée**. Chaque palier envoie une sonde toutes les 2 s.

| Charge de fond | Sondes reçues | p50 | p95 | max |
|---|---|---|---|---|
| 0 ligne/s | 20/20 | 0,04 s | 0,10 s | 0,14 s |
| 500 lignes/s | 20/20 | 0,16 s | 0,19 s | 0,19 s |
| 2 000 lignes/s | 20/20 | 0,10 s | 0,13 s | 0,14 s |
| 5 000 lignes/s | 15/15 | 0,10 s | 0,18 s | 0,21 s |

Objectif < 5 s atteint à tous les paliers, sans perte. À 5 000 lignes/s, le TaskManager est à 30 % CPU et 1,9 Gio sur 3.

### 9.8 P2 — Threat intel, risque, explication, réponse

- **Tests unitaires** : 18 dans `tests/test_p2.py`, tous verts. Ils couvrent :
  - threat intel : CIDR le plus spécifique, domaines cités dans l'URL, relecture à chaud, relèvement de gravité unique ;
  - score de risque : criticité, décroissance, plafond ;
  - explications par règle ;
  - signature des décisions ;
  - cibles protégées ;
  - responder ;
  - endpoints et transitions d'état.
- **Réponse semi-automatique sur le labo réel** (`response_block.sh`) : **7/7**.

| Étape | Résultat |
|---|---|
| Incident R1 de l'attaquant → action **proposée**, rien d'exécuté | attaquant joint toujours ssh-target:22 |
| Approbation par le compte lecteur | **403** |
| Approbation analyste → responder → pare-feu side-car | **exécutée en 2,3 s** ; attaquant **coupé**, poste témoin **non affecté** |
| Levée par l'analyste | **levée** ; attaquant rejoint de nouveau le port 22 |
| Décision forgée injectée dans Kafka (signature invalide) | ignorée par l'API et par le responder ; aucun effet |

### 9.9 Bugs trouvés par cette campagne (corrigés et retestés)

| # | Symptôme | Cause | Correctif |
|---|---|---|---|
| 13 | Job CEP en boucle `OutOfMemoryError: Direct buffer memory` après une panne du JobManager | rattrapage Kafka massif, mémoire hors tas trop petite | `task.off-heap.size` 256m, `jdk.nio.maxCachedBufferSize`, limites de fetch Kafka |
| 14 | Chaque job tournait **deux fois** après une recréation du JobManager | `flink-submit` et `flink-watchdog` soumettaient en même temps | verrou `flock` partagé dans le volume des checkpoints |
| 15 | Reprise depuis un checkpoint **ancien** après `docker compose up` | arrêt propre du JobManager sans HA = jobs suspendus, checkpoints effacés | `stop_signal: SIGKILL` sur le JobManager ; vérifié : reprise depuis le dernier checkpoint |
| 16 | **Tous les topics effacés** à la recréation du conteneur Kafka (journal des statuts compris) | l'image écrit dans `/tmp/kraft-combined-logs`, dans le conteneur | `KAFKA_LOG_DIRS` sur le volume nommé `kafka-data` ; vérifié (9.4) |
| 17 | 4 requêtes légitimes sur 5 classées attaque web | motifs trop larges (`alert(`, `sleep(`, `union select`, `; insert`) | motifs exigeant une syntaxe SQL/JS réelle |
| 18 | SQLi double encodée ou commentée, traversée, injection de commande non vues | décodage unique, pas de familles Traversal / CmdInjection | décodage répété, commentaires retirés, 2 familles ajoutées à R5 |
| 19 | Après un redémarrage brutal du PC, les 3 jobs Flink resoumis **en boucle**, toujours en échec (`EOFException`) | le dernier checkpoint de chaque job avait un `_metadata` vide (écriture interrompue), et un seul checkpoint était gardé | `submit.sh` écarte un checkpoint vide ou illisible et reprend du précédent ; `state.checkpoints.num-retained: 3` ; vérifié le 6 décembre : reprise des 3 jobs |
| 20 | Le classifieur et l'autoencodeur semblaient détecter Bot, même jamais vu (94,6 %) | feature `init_bwd_win_byts` propre au réseau de capture de CIC-IDS2017 | feature exclue (ablation) ; les résultats honnêtes sont publiés (9.1) |
| 21 | Le classifieur classait en Normal les 114 flux d'un scan nmap du labo (probabilité de PortScan < 1e-5). Il reconnaît pourtant PortScan sur le test de CIC-IDS2017. L'autoencodeur levait de fausses anomalies sur les flux HTTP et SSH | **écart entre entraînement et production** : cicflowmeter 0.1.9 (labo) ne calcule pas les features comme le CICFlowMeter Java du dataset. Il mesure la trame au lieu de la charge utile et prend l'en-tête IP au lieu de l'en-tête TCP. Il calcule des écarts-types de population et ne redécoupe pas les super-paquets TSO/GRO (trames jusqu'à 5 814 octets). Les drapeaux TCP du dataset ne sont pas reproductibles | `ingestion/netflow/cic_java.py` recalcule les features selon les conventions Java (bourrage Ethernet et premier paquet compté deux fois compris), avec des tests dont les valeurs attendues viennent de flux réels du dataset. Le flux est terminé sur le premier FIN. Les 7 features de drapeaux sont retirées et les modèles ré-entraînés. Les flux de durée nulle ne sont pas notés. **Vérifié** : les 72 flux complets d'un scan ont exactement la signature des flux PortScan du dataset ; pendant la démo, 73/73 sont classés PortScan (`lab_demo_ml.json`) |
| 22 | La tuile « Incidents ouverts » de la console affichait 200, puis 201, alors que l'API comptait 627 incidents ouverts | la console comptait les incidents de sa liste. Or, à la connexion, le snapshot de la WebSocket n'en envoie que 200 : les prioritaires, critiques et récents en tête | l'API ajoute le compte réel (`incident_counts`) aux statistiques qu'elle envoie chaque seconde, ainsi qu'à `/api/stats`. La tuile affiche ce compte et la liste indique « 200 affichés sur 627 ». **Vérifié** dans la console : 627 |
| 23 | Après une mise à jour, le navigateur gardait l'ancienne console | `index.html` était servi sans `Cache-Control`. Le navigateur le réutilisait sans revalider (cache heuristique), et il pointait vers l'ancien script | `expires -1` sur `index.html` (`Cache-Control: no-cache`) et `expires 1y` sur les scripts aux noms hachés. On utilise `expires` plutôt que `add_header`, qui aurait annulé les en-têtes de sécurité du serveur. **Vérifié** : en-têtes de cache et de sécurité présents |
| 24 | Pendant l'inondation HTTP de la démo, R3 signalait le **serveur web** 172.30.0.11 comme scanner : 7 alertes, jusqu'à 930 ports distincts en 30 s. Émises 15 à 30 s après les flux, elles faisaient aussi le pic de latence du panneau ENF-01 de Grafana | le flowmeter termine un flux sur son premier FIN, comme CICFlowMeter. La fin de chaque connexion HTTP ouvre donc un flux du port 80 du serveur vers le port éphémère du client : 1 091 flux vers 1 027 ports pendant la démo. Sous charge, la capture perd aussi des SYN, et des flux commencent par le SYN-ACK du serveur | le flowmeter ajoute le marqueur `first_pkt_ack` : le flux commence par un paquet TCP qui porte ACK. Le parseur le garde à côté des features, hors du modèle (`FLOW_MARKERS`), et la vue de R3 écarte ces flux. Le rejeu CIC-IDS2017, sans marqueur, compte comme avant. **Vérifié** (`lab_demo_r3_fix.txt`) : sur une nouvelle démo, 172.30.0.11 atteint 989 ports sur 30 s avec tous les flux et 0 avec le filtre, sans aucune alerte R3 sur les serveurs. Le scan nmap reste à 71 ports, et R3 le signale à +9,8 s. Intégration : 14/14 |
| 25 | L'explication d'un incident affichait « … requêtes HTTP en 10 s depuis None » (R6), de même pour R3 et R4 | l'incident ne garde de chaque alerte qu'un résumé, sans l'IP source, qui est sa clé. L'explication de la dernière alerte lisait ce résumé tel quel ; celle des 10 dernières alertes remettait déjà l'IP | `explain_incident` remet l'IP de l'incident. Le résumé garde aussi l'IP de destination : les actions recommandées nomment la cible. **Vérifié** : « 1849 requêtes HTTP en 10 s depuis 172.30.0.66 », et aucun « None » dans les explications des 13 incidents des IP du labo |

### 9.10 Limites connues

- **Modèles ML** (9.1) :
  - PortScan peu précis (la fin des DoS lents ressemble à un scan) ;
  - DoS Hulk moins bien reconnu en fin d'attaque (dérive temporelle) ;
  - attaque jamais vue (Bot) non détectée par l'autoencodeur sans l'artefact du jeu de données ;
  - labo aligné sur le CICFlowMeter du dataset (bug n° 21), mais trois écarts subsistent :
    - la capture scapy perd des paquets au-delà de quelques milliers par seconde. Sur un scan nmap `-T4`, 115 flux sur 188 n'ont qu'un paquet et ne sont pas notés ;
    - un flux est exporté après 3 s d'inactivité ou 30 s de durée, contre 120 s dans CICFlowMeter ;
    - hydra et sqlmap ne produisent pas les flux de Patator et de Selenium (outils du dataset) : le classifieur ne les reconnaît pas. R1, R2 et R5 les détectent ;
  - pendant l'inondation HTTP du labo, l'autoencodeur lève encore une anomalie `medium` sur le serveur web (une par démo).
- **R3 ne compte que les flux qui commencent sans ACK** (bug n° 24) : les scans dont les sondes portent ACK (nmap `-sA`, `-sW`, `-sM`) lui échappent. Ils servent surtout à cartographier un pare-feu.
- **Seuils fixes** : B9–B11 passent juste sous R3 et R6. La corrélation multi-sources ne voit que ce qui a déjà déclenché une alerte. Une détection « lente » demanderait des fenêtres longues ou des seuils adaptatifs par IP.
- **Threat intel de démonstration** : `config/threat-intel/lab-demo.csv` marque l'attaquant du labo (172.30.0.66) en confiance haute. Ses incidents sont donc relevés d'un niveau. Les vraies listes s'obtiennent par `scripts/update_threat_intel.py`, qui télécharge et n'est donc pas lancé automatiquement.
- **Réponse** : seul le blocage d'IP sur les deux cibles du labo est automatisé (pare-feu side-car). Les autres actions du playbook restent des recommandations.
- **Comptes** : deux comptes locaux (analyste, lecteur), mots de passe dans `.env`. Pas de SSO ni de MFA.

## 8. Reproduire

```powershell
docker compose up -d
docker compose --profile tests run --rm -T tester python tests/integration/test_pipeline.py
docker compose --profile tests run --rm -T tester python tests/integration/load_test.py --rate 1000 --duration 60
docker compose --profile tests run --rm -T tester python tests/integration/test_r4_filter.py
bash tests/integration/stress.sh                    # paliers 1000 à 8000 msg/s, puis panne du TaskManager
docker run --rm -v "${PWD}:/w" -w /w cyberstream/api:0.1 python -m unittest discover -s tests
docker run --rm -v "${PWD}:/w" -w /w --entrypoint python cyberstream/flowmeter:0.1 -m unittest discover -s tests
docker compose run --rm ml python ml/prepare_dataset.py                # sans les features de features.NOT_REPRODUCIBLE
docker compose run --rm ml python ml/train_xgb.py                       # puis --holdout Bot, --drop <features>
docker compose run --rm ml python ml/train_autoencoder.py --holdout Bot
docker compose run --rm ml python ml/calibrate.py                       # seuils choisis sur la validation
docker compose run --rm ml python ml/evaluate.py                        # décision complète sur le test
docker compose run --rm ml python ml/split_comparison.py                # découpage aléatoire contre chronologique
docker compose run --rm ml python ml/promote.py                         # publication dans models/, rechargée à chaud
docker compose run --rm ml python tests/integration/ml_replay_cases.py  # rejeu étiqueté : décisions attendues
docker compose --profile tests run --rm -T tester python tests/integration/test_ml_replay.py
docker compose --profile tests run --rm -T tester python tests/integration/test_detection_coverage.py
docker compose run --rm -T --no-deps -v "${PWD}:/w" -w /w -e PYTHONPATH=/w/api --entrypoint python api tests/integration/test_e2e_latency.py
bash tests/integration/recovery.sh                  # pannes TaskManager puis JobManager sous charge
bash tests/integration/response_block.sh            # blocage approuvé de bout en bout
```

Captures d'écran : `screenshots/console_soc_sous_charge.jpg` (console SOC à 1 440 év./s, latence moyenne de 0,3 s) et `screenshots/grafana_stress.jpg` (débit, lag, back-pressure pendant la montée en charge).
