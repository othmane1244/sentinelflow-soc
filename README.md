# CyberStream AI — SOC temps réel (Kafka · Flink · Machine Learning)

Plateforme SOC miniature qui détecte des cyberattaques **en temps réel**. Les logs SSH et web
et les flux réseau d'un laboratoire d'attaque passent par **Kafka**. **Apache Flink** les
normalise puis les analyse avec des règles de corrélation (CEP) et deux modèles de **Machine
Learning** exportés en ONNX : un classifieur XGBoost et un autoencodeur. Les alertes sont
regroupées en incidents dans une **console SOC**, où un analyste peut approuver le blocage
d'un attaquant.

Projet du TP 8 Big Data (Projet 2/2).

**Sommaire** — [Démo en 15 minutes](#démo-en-15-minutes) ·
[Architecture](#architecture) · [Détection](#détection) ·
[Résultats ML](#résultats-ml-cic-ids2017) · [Entraîner les modèles](#entraîner-les-modèles) ·
[Tests](#tests) · [Sécurité](#sécurité) · [Décisions techniques](#décisions-techniques-et-écarts-au-cahier-des-charges) ·
[Arborescence](#arborescence)

---

## Démo en 15 minutes

### Prérequis

- **Docker Desktop** (ou Docker Engine) avec Docker Compose v2, et **au moins 12 Go de RAM
  alloués à Docker** (Docker Desktop → *Settings* → *Resources*). Prévoir environ 15 Go de disque.
- **Git**, et **Python 3** pour le script de configuration.
- Ports libres sur `127.0.0.1` : 3000, 3001, 5601, 8000, 8080, 8081, 9090.

Le dataset CIC-IDS2017 n'est **pas** nécessaire pour la démo : les modèles entraînés sont
fournis dans `models/`.

### 1. Récupérer le projet et générer la configuration

```powershell
git clone https://github.com/othmane1244/sentinelflow-soc.git
```

```powershell
cd sentinelflow-soc
```

```powershell
py -3 scripts/init_env.py
```

Sous Linux ou macOS, utiliser `python3 scripts/init_env.py`.

Le script copie `.env.example` en `.env`. Il génère les secrets de l'API, les mots de passe
des deux comptes de la console et celui de Grafana. `.env` n'est jamais versionné. Les identifiants à utiliser
sont `SOC_ANALYST_USER` / `SOC_ANALYST_PASSWORD`, à lire dans `.env`.

### 2. Démarrer la plateforme

```powershell
docker compose up -d --build
```

La première construction télécharge plusieurs Go (PyFlink, images Elastic) : compter 15 à
30 minutes. Pour vérifier :

```powershell
docker compose ps
```

Tous les services doivent être `running` ou `healthy`. `flink-submit` doit être sorti avec le
code 0 après avoir soumis les 3 jobs Flink :

```powershell
docker compose logs flink-submit
```

### 3. Ouvrir la console SOC

Ouvrir **http://localhost:3000** et se connecter avec le compte `analyste`, dont le mot de passe
est `SOC_ANALYST_PASSWORD` dans `.env`.

| Interface | URL | Accès |
|---|---|---|
| **Console SOC** | http://localhost:3000 | `analyste` (lecture + actions) ou `lecteur` (lecture) |
| API (OpenAPI) | http://localhost:8000/docs | jeton de la console |
| Flink | http://localhost:8081 | jobs, checkpoints |
| Kafka UI | http://localhost:8080 | topics, messages |
| Kibana | http://localhost:5601 | événements et alertes indexés |
| Grafana | http://localhost:3001 | `admin` / `GRAFANA_ADMIN_PASSWORD` |
| Prometheus | http://localhost:9090 | métriques |

### 4. Lancer les attaques du laboratoire

```powershell
docker compose exec attacker bash /scripts/scenario_full.sh
```

Le scénario dure quelques minutes et enchaîne un scan de ports, des injections SQL et XSS, puis une
force brute SSH. Dans la console, les alertes de l'attaquant `172.30.0.66` apparaissent en
quelques secondes et sont regroupées en un incident :

| Étape | Alertes attendues |
|---|---|
| Scan de ports (nmap) | **PortScan du classifieur ML** (high), puis **R3** PortScan (medium) quelques secondes après |
| Injections SQL et XSS (sqlmap, curl) | **R5** WebAttack (high), puis **R4** ScanThenExploit (critical) : scan suivi d'une exploitation |
| Force brute SSH (hydra) | **R1** BruteForce (high), puis **R2** AccountCompromise (critical) : connexion réussie après les échecs |

Couche ML pendant cette démo (mesurée le 6 décembre) :
- le classifieur classe en PortScan les 73 flux complets du scan. Son alerte arrive 6 s
  avant celle de R3 ;
- il ne reconnaît ni les injections de sqlmap ni la force brute de hydra : ces outils
  diffèrent de ceux de CIC-IDS2017. R5, R1 et R2 les détectent ;
- l'autoencodeur ne lève aucune fausse alerte.

Ce résultat suppose que le labo calcule les features comme l'outil qui a produit le dataset.
Voir [l'alignement du flowmeter](#résultats-ml-cic-ids2017).

Autres scripts, à lancer de la même façon : `portscan.sh`, `sqli.sh`, `xss.sh`,
`bruteforce_ssh.sh` et `dos_http.sh` (**R6** DoS).

### 5. Analyser et répondre

Cliquer sur l'incident pour ouvrir son panneau de détail :
- **explication** : pourquoi chaque alerte a été levée, avec les preuves et les actions recommandées ;
- étapes de la **kill chain**, indicateurs de **threat intelligence**, **risque** de l'actif visé ;
- **réponse** : proposer le blocage de l'IP source sur l'actif visé, puis l'**approuver**. Seul le
  compte `analyste` peut le faire. La décision est signée et journalisée. Le service `responder`
  l'applique sur le pare-feu side-car de la cible (`fw-ssh` ou `fw-web`) pendant 1 h : si on
  relance l'attaque, elle est bloquée.

Le statut de l'incident (nouveau, en cours, résolu, faux positif) survit au redémarrage de l'API.

### 6. (Optionnel) Rejouer CIC-IDS2017

Il faut le dataset (voir [data/README.md](data/README.md)) et `ml/prepare_dataset.py`, qui
produit `data/processed/replay.parquet` :

```powershell
docker compose --profile replay run --rm replay python replay_producer.py --file /data/processed/replay.parquet --speed 50
```

`--speed 1` correspond à 20 flux/s, le débit moyen d'origine ; `--speed 50` à 1 000 flux/s
(test T4). Le lag des consumers se suit dans Grafana.

### 7. Arrêter

```powershell
docker compose down
```

Les topics Kafka et les index Elasticsearch sont conservés dans des volumes.
`docker compose down -v` les efface.

---

## Architecture

```mermaid
flowchart LR
  subgraph SRC["Sources"]
    direction TB
    subgraph LAB["Labo Docker isolé (réseau cyberstream-lab, sans Internet)"]
      ATT["attacker 172.30.0.66<br/>nmap · hydra · sqlmap · ab"]
      BEN["benign 172.30.0.20<br/>trafic légitime"]
      SSH["ssh-target 172.30.0.10<br/>OpenSSH + pare-feu fw-ssh"]
      WEB["dvwa 172.30.0.11<br/>Apache/PHP + pare-feu fw-web"]
      ATT --> SSH & WEB
      BEN --> SSH & WEB
    end
    CFM["flowmeter<br/>CICFlowMeter"]
    FB["Filebeat"]
    RP["replay<br/>CIC-IDS2017 ×1 à ×100"]
    SSH -->|auth.log| FB
    WEB -->|access.log| FB
    LAB -.->|paquets| CFM
    CFM -->|flux JSON| FB
  end

  subgraph KAFKA["Kafka 3.7 (KRaft)"]
    RAW[["raw-ssh · raw-web · raw-netflow"]]
    EN[["events-normalized"]]
    DLQ[["dead-letter"]]
    AL[["alerts"]]
    RA[["response-actions"]]
  end

  subgraph FLINK["Flink 1.18 · PyFlink"]
    J1["Job 1 · Normalisation<br/>parseurs, signatures web"]
    J2["Job 2 · Features + ML<br/>XGBoost + autoencodeur ONNX"]
    J3["Job 3 · CEP<br/>règles R1 à R6"]
  end

  FB --> RAW
  RP --> RAW
  RAW --> J1
  J1 --> EN
  J1 -->|illisibles| DLQ
  EN --> J2
  EN --> J3
  J2 --> AL
  J3 --> AL
  AL -.->|"R4 : PortScan + WebAttack"| J3
  MOD[("models/<br/>ONNX + metadata.json")] -.->|rechargement à chaud| J2

  AL --> API["FastAPI<br/>incidents · corrélation<br/>threat intel · risque"]
  API <--> UI["Console SOC<br/>React + nginx"]
  API -->|blocage approuvé| RA
  RA --> RESP["responder"]
  RESP -->|iptables| SSH & WEB
  EN & AL --> IDX["indexeur"]
  IDX --> ES[("Elasticsearch")]
  ES --> KB["Kibana"]
  PROM["Prometheus"] --> GF["Grafana"]
```

| Couche | Outils | Dossier |
|---|---|---|
| Sources | Labo Docker (OpenSSH, DVWA, nmap, hydra, sqlmap, ab), Filebeat 8.14, CICFlowMeter, producer de rejeu | `lab/`, `ingestion/` |
| Ingestion | Kafka 3.7 en mode KRaft, Kafka UI | `ingestion/create_topics.sh` |
| Traitement | Flink 1.18 / PyFlink (SQL + fonctions Python), 3 jobs | `flink-jobs/` |
| ML | XGBoost, PyTorch, scikit-learn, ONNX Runtime | `ml/`, `models/` |
| Stockage | Elasticsearch 8.14, Kibana | `api/app/indexer.py`, `monitoring/kibana/` |
| Visualisation | FastAPI + React (Vite, Recharts), Prometheus + Grafana | `api/`, `console/`, `monitoring/` |
| Réponse | décisions signées, `responder`, pare-feu side-car | `api/app/response.py`, `api/app/responder.py`, `lab/firewall/` |
| Code partagé | schéma commun, parseurs, signatures, gravité, prétraitement, inférence | `common/cyberstream_common/` |

**Topics Kafka**

| Topic | Écrit par | Lu par |
|---|---|---|
| `raw-ssh`, `raw-web`, `raw-netflow` | Filebeat, producer de rejeu | job 1 |
| `events-normalized` | job 1 (schéma commun, identifiant déterministe) | jobs 2 et 3, indexeur |
| `dead-letter` | job 1 (messages illisibles, avec la cause) | Kafka UI |
| `ip-features` | job 2 (features par IP, fenêtre 60 s, pas de 10 s) | indexeur (Kibana) |
| `alerts` | job 2 (ML), job 3 (CEP) | API, indexeur, job 3 (R4) |
| `incident-status` | API (statuts des incidents) | API, au redémarrage |
| `response-actions` | API (décisions signées), responder (résultats) | responder, API |

---

## Détection

| Détecteur | Ce qu'il détecte | Condition par défaut (`.env`) | Gravité |
|---|---|---|---|
| **R1** | Force brute SSH | ≥ 20 échecs depuis une IP en 60 s | high |
| **R2** | Compte compromis | ≥ 20 échecs puis un succès en 5 min | critical |
| **R3** | Scan de ports | ≥ 50 ports distincts en 30 s ; les flux qui commencent par un ACK (restes de connexions) ne comptent pas | medium |
| **R4** | Scan puis exploitation | scan (R3, ou PortScan ML de probabilité ≥ 0,9), puis attaque web signée de la même IP en moins de 10 min | critical |
| **R5** | Attaque web | signature SQLi, XSS, traversée de répertoire, injection de commande | high |
| **R6** | DoS HTTP | ≥ 1 000 requêtes en 10 s | high |
| **Classifieur** | 6 familles d'attaques sur chaque flux réseau : DoS, DDoS, PortScan, BruteForce, WebAttack, Bot | probabilité ≥ seuil `low` / `high` de la classe prédite, calibré sur la validation | low, high |
| **Autoencodeur** | flux anormal, y compris une attaque jamais vue | erreur de reconstruction > seuil calibré | medium (critical s'il confirme le classifieur) |

Les règles R1 à R6 sont écrites en Flink SQL (`MATCH_RECOGNIZE` et fenêtres `HOP`). Les modèles
ML tournent dans le job 2 via ONNX Runtime, en moins de 100 µs par flux. Le job recharge les
modèles à chaud quand `models/metadata.json` change.

L'API regroupe les alertes d'une même IP à moins de 5 min en un incident. La gravité est relevée
d'un niveau quand deux détecteurs différents se recoupent.

---

## Résultats ML (CIC-IDS2017)

Toutes les mesures portent sur le **jeu de test** (307 863 flux). Ce jeu est la dernière
tranche chronologique de chaque attaque : ni l'entraînement ni le réglage des seuils ne l'ont
vu. Le détail est dans [`reports/ml/evaluation.md`](reports/ml/evaluation.md).

**Méthode**

- **Données.** 2 830 696 flux lus, dont 2 198 955 uniques après retrait des doublons exacts,
  répartis en 7 classes. 511 flux contradictoires (mêmes features, labels différents) sont
  retirés de l'entraînement.
- **Découpage chronologique** par (jour, label d'origine) : 70 % entraînement, 15 % validation,
  15 % test, avec 1 % de purge à chaque frontière.
- **Features.** 30 features choisies sur l'entraînement seul. 9 features que le labo ne peut
  pas reproduire sont exclues d'office (`features.NOT_REPRODUCIBLE`) :
  - `init_fwd_win_byts` et `init_bwd_win_byts`, artefacts du réseau de capture (voir
    l'ablation) ;
  - les 7 compteurs de drapeaux TCP, dont les valeurs dans CIC-IDS2017 sont binaires et sans lien
    avec les vrais drapeaux : une sonde SYN suivie d'un RST y donne `psh = 1` et `syn = rst = 0`.
- **Domaine.** Le dataset ne contient aucun flux de durée nulle : CICFlowMeter leur donne un
  débit infini. Le modèle ne note donc pas ces flux (un seul paquet capturé). Ils restent
  visibles des règles CEP.
- **Prétraitement.** Transformation log signée puis standardisation, avec le même code dans
  Flink.
- **Seuils par classe**, choisis sur la validation sous un budget de faux positifs
  (`ml/calibrate.py`), jamais sous ceux du cahier.

**Classifieur XGBoost.** Macro-F1 **0,815**, F1 pondéré 0,986, inférence ONNX en 21 µs par
flux. Autoencodeur : AUC 0,919, en 6 µs par flux.

| Classe | Normal | DoS | DDoS | PortScan | BruteForce | WebAttack | Bot |
|---|---|---|---|---|---|---|---|
| F1 | 0,993 | 0,923 | 0,996 | 0,300 | 0,937 | 0,946 | 0,613 |

**Décision déployée** (classifieur, autoencodeur et règles de gravité), comparée aux seuils du
cahier sur le même test :

| Seuils | Flux Normal alertés | Fausses alertes/h à 20 flux/s (avant déduplication) | Fenêtres « hôte légitime × minute » avec fausse alerte | Flux d'attaque alertés | Précision des alertes |
|---|---|---|---|---|---|
| Cahier (0,6 / 0,9 / p99) | 0,62 % | 446 | 5,0 % | 92,9 % | 96,4 % |
| Seuil global calibré | 0,090 % | 65 | 0,74 % | 89,4 % (Bot : 31 %) | 99,4 % |
| **Seuils par classe (déployés)** | **0,090 %** | **65** | **0,76 %** | 87,7 % (Bot : 74 %) | **99,4 %** |

Avec les seuils déployés, voici la part des fenêtres (IP source × minute) d'attaque qui reçoivent
au moins une alerte, c'est-à-dire ce que voit l'analyste :

| | Bot | BruteForce | DDoS | WebAttack | PortScan | DoS |
|---|---|---|---|---|---|---|
| Fenêtres alertées | 82 % | 95 % | 100 % | 100 % | 75 % | 67 % |

**Comparaisons**

- **Découpage aléatoire.** Il donne un macro-F1 de 0,944 au lieu de 0,815, soit 13 points de
  score illusoire (`reports/ml/split_comparison.md`).
- **Ablation** (`reports/ml/ablation/`) :
  - avec `init_bwd_win_byts`, le macro-F1 tombe à 0,744, contre 0,825 sans les features de
    fenêtre TCP ;
  - retirer aussi les drapeaux TCP coûte 0,01 point (0,825 puis 0,815) : c'est le prix de
    features que le labo calcule comme le dataset.
- **Modèles de référence** sur le même test : MLP 0,750, Random Forest 0,602
  (`reports/model_comparison.md`).
- **Rejeu dans la stack.** 210 flux de test rejoués dans Kafka, une IP par flux : **210/210**
  décisions de Flink identiques à l'évaluation hors ligne (`reports/tests/ml_replay.md`).

**Limites**

- **Attaque jamais vue.** On retire Bot de l'entraînement : XGBoost classe alors 100 % de ses
  flux en Normal, et l'autoencodeur n'en signale aucun au seuil p99. Sans l'artefact
  `init_bwd_win_byts`, le trafic du botnet ressemble à du trafic web ordinaire. Avec
  l'artefact, l'autoencodeur en signalait 94,6 % : un résultat trompeur, que l'ablation a mis
  au jour. L'objectif T6 (≥ 80 %) n'est donc pas atteint honnêtement.
- **Objectif T5** (macro-F1 ≥ 0,95) : non atteint. On obtient 0,815 en découpage chronologique
  et 0,944 même en découpage aléatoire.
- **PortScan** a une précision de 0,19 : la fin des DoS lents ressemble à un scan. L'alerte est
  levée, mais avec le mauvais type. R3 confirme les scans du labo.
- **DoS.** Dans le test, les dernières minutes de DoS Hulk sont prédites avec moins de confiance
  qu'en validation (dérive temporelle). Avec le seuil relevé de DoS, 67 % des fenêtres DoS sont
  alertées. La règle R6 couvre les DoS HTTP du labo.
- **Labo et dataset.** Le flowmeter du labo calcule maintenant les features comme le
  CICFlowMeter de CIC-IDS2017 (décision 14). Trois écarts subsistent :
  - à plusieurs milliers de paquets par seconde, la capture scapy perd des paquets. Un scan
    nmap `-T4` donne surtout des flux d'un seul paquet, que le modèle ne note pas ;
  - un flux est exporté après 3 s d'inactivité ou 30 s de durée, pour la latence. CICFlowMeter
    le coupe à 120 s ;
  - hydra et sqlmap ne produisent pas les mêmes flux que les outils de CIC-IDS2017 (Patator,
    Selenium) : le classifieur ne les reconnaît pas.
- **Le macro-F1 est bien plus bas que le F1 pondéré** : les classes rares (quelques centaines de
  flux) pèsent autant que Normal (260 000 flux).

---

## Entraîner les modèles

Tout tourne dans le conteneur `ml` (Python 3.11, XGBoost, PyTorch, ONNX). Télécharger d'abord les
8 CSV « GeneratedLabelledFlows » de CIC-IDS2017 dans `data/raw/cic-ids2017/` (voir
[data/README.md](data/README.md)).

```powershell
docker compose build ml
```

| Étape | Commande (`docker compose run --rm ml python …`) | Rôle |
|---|---|---|
| 1 | `ml/prepare_dataset.py` | nettoyage, découpage **chronologique** 70/15/15, transformation log, sélection de 30 features sur le train, sans les 9 features non reproductibles |
| 2 | `ml/train_xgb.py` | classifieur XGBoost, export ONNX vérifié |
| 3 | `ml/train_autoencoder.py --holdout Bot` | autoencodeur PyTorch entraîné sur le trafic Normal seul |
| 4 | `ml/calibrate.py` | seuils d'alerte **par classe** choisis sur la **validation** sous un budget de faux positifs |
| 5 | `ml/evaluate.py` | évaluation de la décision complète sur le **test**, comparée à `Detector.detect()` |
| 6 | `ml/promote.py` | vérification, puis publication dans `models/` : le job Flink la charge à chaud |
| option | `ml/train_xgb.py --holdout Bot`, `ml/train_xgb.py --drop <features>`, `ml/train_baselines.py`, `ml/split_comparison.py` | attaque jamais vue, ablation, références Random Forest et MLP, découpage aléatoire contre chronologique |

Les étapes 2 à 5 travaillent dans `models/staging/`. Le job Flink ne lit que `models/`, où
`promote.py` publie une version complète et vérifiée : fichiers ONNX nommés par version,
`metadata.json` écrit en dernier, version précédente gardée pour revenir en arrière. Sans le
dataset, `ml/make_synthetic.py` produit un petit jeu synthétique pour tester la chaîne. Ses
métriques n'ont aucune valeur.

---

## Tests

Tests unitaires : code partagé, incidents, API, inférence, préparation des données.

```powershell
docker compose run --rm ml python -m unittest discover -s tests -v
```

Tests sur la stack démarrée (service `tester`, profil `tests`) :

```powershell
docker compose --profile tests run --rm -T tester python tests/integration/test_pipeline.py
```

```powershell
docker compose --profile tests run --rm -T tester python tests/integration/load_test.py --rate 1000 --duration 60
```

```powershell
docker compose --profile tests run --rm -T tester python tests/integration/test_detection_coverage.py
```

Le rapport complet, avec les preuves, est dans
[`reports/tests/RAPPORT_TESTS.md`](reports/tests/RAPPORT_TESTS.md). Résultats principaux :
- règles R1 à R6 : 13/13 vérifications ;
- 1 000 messages/s pendant 60 s : 0 perte, alerte p95 à 0,45 s ;
- panne d'un TaskManager ou du JobManager : 0 perte, 0 désordre ;
- console : p95 ≤ 0,19 s jusqu'à 5 000 lignes/s ;
- faux positifs web : 0/5.

| Test de recette | Procédure | Exigences |
|---|---|---|
| T1 | `docker compose up -d` puis `docker compose ps` : tout est `running` / `healthy`, `flink-submit` sorti en 0 | ENF-09 |
| T2 | `bruteforce_ssh.sh` : R1 puis R2 dans la console, latence < 5 s | EF-10, ENF-01 |
| T3 | `portscan.sh` → R3 et PortScan du classifieur ; `scenario_full.sh` → R4 | EF-10 |
| T4 | rejeu `--speed 50` : lag stable dans Grafana (« Lag des consumers ») | ENF-02 |
| T5 | `reports/xgboost.json` : `test.macro_f1` ≥ 0,95. **Non atteint : 0,815** (découpage chronologique, voir Résultats ML) | EF-08 |
| T6 | `reports/autoencoder.json` : `test.holdout.recall` ≥ 0,80. **Non atteint sur Bot : 0 %** sans l'artefact (voir Limites) | EF-09 |
| T7 | pendant un rejeu : `docker compose kill flink-taskmanager` puis `docker compose start flink-taskmanager` ; les jobs repartent du dernier checkpoint | ENF-04 |
| T8 | une ligne quelconque écrite dans `raw-web` apparaît dans `dead-letter` et le job continue | EF-06 |

---

## Sécurité

- Les ports ne sont publiés que sur `127.0.0.1` (`BIND_ADDR`). Kafka UI, Flink, Kibana et
  Prometheus n'ont pas d'authentification propre.
- Console et API :
  - deux rôles, `analyste` (change les statuts, approuve les blocages) et `lecteur` (consultation) ;
  - jeton signé de 8 h, gardé pour l'onglet seulement ;
  - verrouillage après 5 échecs en 5 min, et limitation des tentatives par nginx ;
  - WebSocket authentifiée.
- Réponse : chaque décision est signée (HMAC) et journalisée dans `response-actions`. Aucun
  blocage ne s'applique sans approbation humaine.
- Le laboratoire est isolé sur son propre réseau Docker, sans accès à Internet (ENF-07). Le mot de
  passe faible du compte `admin` de la cible SSH est volontaire : hydra doit le trouver (R2).
- `scripts/update_threat_intel.py` télécharge des listes publiques d'indicateurs. Il ne s'exécute
  que si on le lance explicitement.

---

## Décisions techniques et écarts au cahier des charges

1. **CEP en Flink SQL.** PyFlink n'expose pas la bibliothèque CEP de l'API DataStream, qui est
   en Java seulement. Les séquences R1, R2 et R4 utilisent `MATCH_RECOGNIZE`. Les seuils sur
   fenêtre R3 et R6 utilisent des agrégations `HOP`. R5 est un filtre. Le job 3 tourne
   entièrement dans la JVM.
2. **Latence et garanties de livraison.** ENF-01 (< 5 s), ENF-04 (checkpoint toutes les 30 s) et
   ENF-05 (exactly-once) se contredisent si l'on écrit dans Kafka en mode transactionnel : une
   alerte ne devient visible qu'au checkpoint suivant. Choix retenu :
   - consommation exactly-once : offsets Kafka et état Flink sont restaurés ensemble ;
   - écritures at-least-once ;
   - identifiants d'événement (uuid5 de topic:partition:offset) et d'alerte (MD5 de la règle, de
     l'IP et du début du motif) déterministes : un rejeu après panne réécrit les mêmes documents
     dans Elasticsearch, et l'API ignore les doublons.

   `SINK_DELIVERY_GUARANTEE=exactly-once` reste disponible.
3. **Watermark à 2 s au lieu de 5 s** (`WATERMARK_DELAY_S`). Avec 5 s de retard toléré, la
   latence dépasserait toujours 5 s. `table.exec.source.idle-timeout` empêche une partition vide
   de bloquer les watermarks, et le conteneur `benign` produit un trafic continu.
4. **6 slots sur un TaskManager** : 3 jobs de parallélisme 2.
5. **Indexeur Python au lieu de Kafka Connect.** Le connecteur Elasticsearch Sink repose sur le
   client 7.x, fragile face à Elasticsearch 8. L'indexeur valide les offsets après chaque `_bulk`
   réussi et utilise les identifiants déterministes comme `_id`.
6. **Regroupement (EF-12) et fusion des détecteurs dans l'API**, la seule à voir les alertes des
   deux jobs.
7. **R6 limité aux requêtes HTTP.** En rejeu ×50, des hôtes légitimes de CIC-IDS2017 dépassent
   1 000 flux en 10 s. Les DoS du dataset relèvent du classifieur.
8. **Labels écartés.** Infiltration (36 flux) et Heartbleed (11 flux) n'entrent dans aucune des 7
   classes et sont trop rares pour être appris.
9. **Méthode ML.**
   - Découpage chronologique : le test est la fin de chaque attaque, jamais vue à l'entraînement.
     Un découpage aléatoire place des flux voisins des deux côtés et surestime les scores.
   - Doublons et flux contradictoires (mêmes features, labels différents) retirés.
   - Seuils calibrés **par classe** sur la validation, sous un budget de faux positifs, au lieu
     des valeurs fixes 0,6 / 0,9 / p99 du cahier : celles-ci produisaient 446 fausses alertes par
     heure sur le test, contre 65 avec les seuils calibrés. Un seuil global au même budget faisait
     tomber la détection de Bot à 31 % ; avec des seuils par classe, elle reste à 74 %.
   - Features non reproductibles exclues : `init_bwd_win_byts`, artefact du réseau de capture
     qui gonflait les résultats (en particulier ceux de l'autoencodeur sur Bot), et les drapeaux
     TCP du dataset.
10. **Une alerte ML par minute, pas par flux.** Un scan ou un DoS produirait des milliers
    d'alertes. Le job 2 garde la première détection par (IP, type, détecteur, gravité, minute).
11. **R4 ne s'appuie que sur des preuves fiables**, une signature web (R5) et un scan R3 ou ML
    ≥ 0,9, et ne lit pas ses propres alertes : pas de boucle `alerts` → CEP.
12. **Attaquant Ubuntu 24.04 au lieu de Kali** : image figée (ENF-10), plus légère, mêmes outils.
13. **Kafka avec volume persistant** (`kafka-data`). Les topics, et donc les statuts des incidents,
    survivent à `docker compose down`.
14. **Flowmeter du labo aligné sur le CICFlowMeter de CIC-IDS2017** (`ingestion/netflow/cic_java.py`).
    cicflowmeter 0.1.9 (Python) ne calcule pas les features comme le CICFlowMeter Java du
    dataset. Avant correction, le classifieur classait en Normal les 114 flux d'un scan nmap du
    labo. On reproduit donc les conventions de l'outil d'origine, y compris ses défauts :
    - charge utile au lieu de la trame, bourrage Ethernet compris ;
    - en-tête TCP au lieu de l'en-tête IP ;
    - écarts-types d'échantillon ;
    - premier paquet compté deux fois dans les statistiques globales ;
    - super-paquets TSO/GRO redécoupés au MTU ;
    - flux terminé sur le premier FIN.
    Les tests prennent pour valeurs attendues celles de flux réels du dataset. Après correction,
    les 73 flux complets du scan sont classés PortScan.

---

## Arborescence

```
├── docker-compose.yml     # toute la pile, profils storage / monitoring / lab / replay / tools / tests
├── .env.example           # paramètres (copiés en .env par scripts/init_env.py, non versionné)
├── common/                # paquet Python partagé : schéma, parseurs, signatures, gravité, prétraitement, inférence ONNX
├── ingestion/             # topics, filebeat.yml, producer de rejeu, capture CICFlowMeter alignée sur CIC-IDS2017
├── flink-jobs/            # job_normalize.py, job_detect.py, job_cep.py, image Flink, soumission et reprise
├── ml/                    # préparation, XGBoost, autoencodeur, calibration, évaluation, promotion
├── models/                # version publiée : metadata.json + fichiers ONNX qu'il désigne
├── api/                   # FastAPI (incidents, WebSocket, réponse, /metrics), indexeur, responder
├── console/               # console SOC React (Vite) servie par nginx
├── lab/                   # cible SSH, DVWA, attaquant, pare-feu side-car, scripts d'attaque
├── monitoring/            # Prometheus, Grafana, Kibana
├── config/                # inventaire des actifs, indicateurs de threat intel
├── federated/             # apprentissage fédéré (lot optionnel)
├── scripts/               # init_env.py, update_threat_intel.py
├── tests/                 # tests unitaires et d'intégration
├── reports/               # métriques ML, rapport de tests et preuves
└── docs/                  # rapport d'usage de l'IA
```
