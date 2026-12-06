# Rapport d'utilisation de l'IA

Exigé par l'énoncé du TP 8 : outils utilisés, ce qu'ils ont produit et preuve que l'équipe comprend
le code rendu. À compléter au fil du projet. Chaque membre relit et explique les modules qu'il n'a
pas écrits (revue croisée, cahier des charges section 11).

## Outils

| Outil | Usage |
|---|---|
| Claude (Anthropic), dans Claude Code | Ossature initiale du dépôt (voir ci-dessous) |
| … | … |

## Journal

### 2026-12-04 · Ossature du dépôt (Claude)

Généré à partir du cahier des charges :
- `docker-compose.yml`, profils, limites mémoire, création des topics ;
- paquet `common/` (schéma, parseurs SSH/Apache/flux, signatures SQLi/XSS, gravité, inférence ONNX) et ses tests unitaires ;
- les 3 jobs PyFlink (normalisation, features + ML, CEP en `MATCH_RECOGNIZE`) ;
- scripts ML (ETL CIC-IDS2017, XGBoost, autoencodeur, Random Forest, MLP, jeu synthétique) ;
- labo d'attaque, Filebeat, capture CICFlowMeter, producer de rejeu ;
- API FastAPI (incidents, WebSocket, métriques), indexeur Elasticsearch, console React ;
- Prometheus, Grafana, Kibana, README.

Ce qui reste à faire par l'équipe : premier lancement et corrections (liste « Points à valider »
du README), réglage des seuils, entraînement sur le vrai dataset, lot fédéré, rapport, vidéo.

### 2026-12-05 · Build, tests et corrections (Claude)

- **Build des images.** Réseau lent (20 à 60 Ko/s) : versions de PyFlink épinglées, `xgboost-cpu`,
  PyTorch rendu optionnel (`ML_WITH_TORCH`) avec un autoencodeur de repli en scikit-learn.
- **Scripts de test écrits :** `tests/integration/` (bout en bout, latence sur trafic réel du labo,
  charge, stress, panne du TaskManager, comptage des pertes), `tests/test_api.py`, et de nouveaux tests
  pour les stats, les incidents et cicflowmeter.
- **Dix défauts trouvés en exécutant la stack, puis corrigés.** La liste et les preuves sont dans
  `reports/tests/RAPPORT_TESTS.md`, section 6.
- **À vérifier par l'équipe.** Il faut comprendre et savoir expliquer chacun de ces correctifs, en
  particulier : R4 en `PROCTIME`, l'agrégation `ONE_PHASE`, l'horodatage des flux à l'export et le
  dédoublonnage borné de l'API. Il faut aussi ré-entraîner sur le vrai CIC-IDS2017 : les modèles
  actuels sortent du jeu synthétique.

### 2026-12-05 · Alertes ML dédoublonnées, R4 filtrée (Claude)

- **Job 2.** Déduplication `ROW_NUMBER() ... ORDER BY proctime` : une alerte ML par (IP, type,
  détecteur, gravité, minute), avec un TTL d'état de 3 min. Résultat : 29 505 → 5 863 alertes au test
  de charge, 1 097 → 11 sur un DoS réel.
- **R4.** Le motif exige une WebAttack signée (R5), et un PortScan venant de R3 ou du ML avec une
  probabilité ≥ 0,9. Nouveau test : `tests/integration/test_r4_filter.py`, 2/5 avant et 5/5 après.
- **API et indexeur.** Ajout des codecs lz4, snappy et zstd. Les tâches de fond de l'API sont
  supervisées, et `/api/health` répond 503 si l'une d'elles échoue.
- **À savoir expliquer.** Pourquoi la déduplication sur le temps de traitement reste en ajout seul
  (pas de rétractation vers Kafka). Pourquoi un TTL est nécessaire. Ce que la déduplication fait
  perdre : le nombre de flux par alerte, qui reste visible dans `events-*`.

### 2026-12-06 · ML sur le vrai CIC-IDS2017, méthode d'évaluation (Claude)

- **Données.** Lecture des 8 CSV « TrafficLabelling », avec corrections :
  - encodage latin-1 ;
  - horodatages sur 12 h sans AM/PM : de 1 h à 7 h, c'est l'après-midi ;
  - lignes vides du fichier WebAttacks ;
  - doublons et flux contradictoires (mêmes features, labels différents).
- **Découpage chronologique** 70/15/15 par (jour, label d'origine), avec une purge aux
  frontières : le test est la fin de chaque attaque. `ml/split_comparison.py` mesure ce qu'un
  découpage aléatoire aurait surestimé.
- **Prétraitement partagé** (`common/cyberstream_common/preprocessing.py`) : log signé puis
  standardisation, identiques à l'entraînement, à l'évaluation et dans Flink.
- **Ablation.** `init_bwd_win_byts` est un artefact de l'environnement de capture : sans cette
  feature, le macro-F1 monte et les faux positifs baissent. Elle est retirée, ainsi que
  `init_fwd_win_byts`.
- **Seuils calibrés** sur la validation selon un budget de faux positifs (`ml/calibrate.py`),
  jamais sous les valeurs du cahier. Ils sont mesurés sur le test par `ml/evaluate.py`.
- **Publication** (`ml/promote.py`) : entraînement dans `models/staging/`, fichiers ONNX nommés
  par version, `metadata.json` écrit en dernier. Le job Flink refuse une version incohérente et
  garde l'ancienne.
- **À savoir expliquer.**
  - Pourquoi un découpage aléatoire surestime les scores sur ce dataset.
  - Pourquoi le macro-F1 baisse alors que le F1 pondéré reste élevé (classes rares, taux de base).
  - Pourquoi l'on fixe un budget de faux positifs plutôt qu'un seuil.

### 2026-12-06 · Labo aligné sur le CICFlowMeter de CIC-IDS2017 (Claude)

- **Constat.** Pendant la démo, le classifieur classe les 114 flux du scan nmap du labo en
  Normal (probabilité de PortScan inférieure à 1e-5).
- **Diagnostic.** Le code de cicflowmeter 0.1.9 et les données de CIC-IDS2017 montrent que les
  deux outils ne calculent pas les mêmes features.
  - Tailles : trame entière contre charge utile. CICFlowMeter Java compte même le bourrage
    Ethernet : 6 octets pour un RST.
  - En-têtes : en-tête IP contre en-tête TCP avec options.
  - Écarts-types : de population contre d'échantillon.
  - Premier paquet compté deux fois dans les statistiques globales de CIC.
  - Super-paquets TSO/GRO.
  - Drapeaux TCP de CIC binaires et incohérents avec les vrais drapeaux.
- **Correctif.**
  - `ingestion/netflow/cic_java.py` recalcule les features selon les conventions Java.
    Ses tests prennent pour valeurs attendues celles de flux réels du dataset.
  - Le flowmeter termine un flux TCP sur son premier FIN, comme CICFlowMeter.
  - Les 7 features de drapeaux sont retirées du modèle, puis tout est ré-entraîné.
  - Les flux de durée nulle ne sont plus notés : ils sont absents du dataset, faute de débit
    fini.
- **À savoir expliquer.**
  - Ce qu'est un décalage entre entraînement et production, et pourquoi de bons scores
    hors ligne ne le révèlent pas.
  - Pourquoi on reproduit un bug de l'outil d'origine (bourrage, premier paquet compté deux
    fois) au lieu de le corriger.

### 2026-12-06 · Compteur d'incidents de la console (Claude)

- **Constat.** Au lancement de la démo, la tuile « Incidents ouverts » affiche 200, alors que
  l'API compte 627 incidents ouverts.
- **Diagnostic.** La console comptait les incidents de sa propre liste. Or, à la connexion,
  le snapshot de la WebSocket n'en envoie que 200 : les plus prioritaires. Après la
  correction, le navigateur affichait encore l'ancienne console, car `index.html` était servi
  sans `Cache-Control`.
- **Correctif.**
  - L'API ajoute le nombre réel d'incidents ouverts et le total (`incident_counts`) aux
    statistiques qu'elle envoie chaque seconde, ainsi qu'à `/api/stats`.
  - La tuile affiche ce nombre. La liste garde sa limite de 200 et indique « 200 affichés sur 627 ».
  - nginx demande de revalider `index.html` à chaque chargement. Les scripts, aux noms
    hachés, sont gardés un an.
- **À savoir expliquer.**
  - Pourquoi un compteur doit venir du serveur et non de la liste affichée.
  - Pourquoi `expires` et pas `add_header` dans une `location` nginx.

### 2026-12-06 · Faux positif R3 sur le serveur web, explications « depuis None » (Claude)

- **Constat.** Pendant la démo, l'inondation HTTP fait signaler le serveur web 172.30.0.11
  comme scanner par R3 : 7 alertes, jusqu'à 930 ports distincts en 30 s. L'explication des
  incidents affiche aussi « depuis None » pour R3, R4 et R6.
- **Diagnostic.**
  - Le flowmeter termine un flux TCP sur son premier FIN, comme CICFlowMeter. Les paquets
    suivants ouvrent un flux du port 80 du serveur vers le port éphémère du client : 1 091 flux
    vers 1 027 ports pendant la démo. R3 les comptait comme des tentatives de connexion.
  - L'incident garde des résumés d'alertes sans IP source, et l'explication de la dernière
    alerte les lisait tels quels.
- **Correctif.**
  - Le flowmeter marque les flux qui commencent par un paquet ACK (`first_pkt_ack`). Le parseur
    garde ce marqueur hors des features du modèle, et R3 ignore ces flux.
  - L'explication remet l'IP de l'incident, et le résumé d'alerte garde l'IP de destination.
  - Vérifié sur une nouvelle démo (aucune alerte R3 sur les serveurs, scan toujours vu) et par
    le test d'intégration (14/14).
- **À savoir expliquer.**
  - Pourquoi un flux peut commencer par un ACK, et pourquoi ce n'est pas une tentative de connexion.
  - Pourquoi le marqueur reste hors du modèle : il n'existe pas dans CIC-IDS2017.
  - Quels scans R3 ne voit plus (sondes avec ACK : nmap `-sA`, `-sW`, `-sM`).

## Parties réécrites ou vérifiées par l'équipe

| Fichier / module | Membre | Vérification ou modification | Date |
|---|---|---|---|
| | | | |

## Questions de compréhension préparées pour la soutenance

Une ou deux réponses courtes par membre, dans ses propres mots :

1. Pourquoi la clé des messages Kafka est-elle l'IP source ?
2. Qu'est-ce qu'un watermark, et pourquoi le retard toléré influe-t-il sur la latence des alertes ?
3. Pourquoi les écritures sont-elles at-least-once alors que la consommation est exactly-once ? Comment évite-t-on les doublons ?
4. Que fait `MATCH_RECOGNIZE` dans la règle R2 ? Pourquoi `AFTER MATCH SKIP PAST LAST ROW` ?
5. Pourquoi l'autoencodeur est-il entraîné uniquement sur le trafic Normal ? Comment le seuil est-il choisi ?
6. Pourquoi ONNX plutôt que les modèles XGBoost et PyTorch natifs dans Flink ?
7. Pourquoi ne garder que la première alerte ML par minute ? Que perd-on, et où retrouver l'information ?
8. Comment un statut d'incident survit-il au redémarrage de l'API ? Et à la recréation du conteneur Kafka ?
9. Pourquoi R4 ne lit-il que les alertes PortScan et WebAttack ? Que se passait-il avant ?
10. Pourquoi le JobManager est-il arrêté par SIGKILL ? Que perdait-on avec un arrêt propre ?
11. Pourquoi une décision de blocage est-elle signée (HMAC) ? Que se passe-t-il si quelqu'un écrit directement dans le topic `response-actions` ?
12. Pourquoi « alert(user) » n'est-il plus une attaque XSS, alors que « alert(1) » l'est ? Quel compromis cela représente-t-il ?
13. Pourquoi le classifieur ne voyait-il pas le scan du labo alors qu'il détecte PortScan sur le test de CIC-IDS2017 ? Comment l'a-t-on prouvé, puis corrigé ?
14. Pourquoi la tuile « Incidents ouverts » plafonnait-elle à 200 ? Pourquoi `index.html` doit-il être revalidé à chaque chargement, alors que les scripts peuvent être gardés un an ?
15. Pourquoi R3 prenait-il le serveur web pour un scanner pendant l'inondation HTTP ? Pourquoi le marqueur `first_pkt_ack` reste-t-il hors du modèle ML, et quels scans R3 ne voit-il plus ?
