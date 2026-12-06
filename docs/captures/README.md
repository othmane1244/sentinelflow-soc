# Captures d'écran de la plateforme

Ces 23 captures ont été prises le 6 décembre 2026, entre 03 h 11 et 03 h 16 UTC, sur la pile lancée en local. Elles suivent deux exécutions :

- la démo du labo, de 02 h 54 à 02 h 56 UTC (scan de ports, injection SQL, XSS, force brute SSH, puis flood HTTP) ;
- le test d'intégration, vers 02 h 58 UTC.

**Méthode.** Les pages ont été capturées par un Edge sans interface (headless), piloté par le protocole DevTools, dans une fenêtre de 1600 px de large. La capture 03 est plus haute (2300 px), pour montrer l'incident en entier. Le script de capture n'est pas versionné.

**Rien n'a été modifié dans les interfaces.**

- La seule action est la sélection de l'incident de l'attaquant dans la console (capture 03). Ses deux propositions de blocage sont restées à l'état « Proposée ».
- Dans Kibana, deux bandeaux cachaient le tableau : « Get the best look… » et « Your data is not secure ». Ils ont été masqués dans le navigateur de capture seulement. Aucun réglage de Kibana n'a changé.

## Index

| Fichier | Outil | Contenu |
|---|---|---|
| `01_console_connexion.png` | Console SOC | Page de connexion. |
| `02_console_vue_generale.png` | Console SOC | Vue générale. Elle montre les compteurs par gravité, la latence moyenne et le p95, les alertes en direct, la matrice MITRE ATT&CK, le risque par actif et les campagnes multi-sources. |
| `03_console_incident_attaquant.png` | Console SOC | Incident de l'attaquant du labo (172.30.0.66) : explication (« 1849 requêtes HTTP en 10 s… »), alertes et deux propositions de blocage. |
| `04_grafana_sante_plateforme.png` | Grafana | Tableau de bord « CyberStream AI — santé de la plateforme ». Il suit le débit par topic, le lag des consumers, les jobs Flink, les checkpoints, la latence événement → alerte (ENF-01), les alertes par gravité et la mémoire des conteneurs. |
| `05_kibana_discover_alertes.png` | Kibana | Discover sur la vue « Alertes ». |
| `06_kibana_discover_evenements.png` | Kibana | Discover sur la vue « Événements normalisés ». |
| `07_kibana_discover_features_ip.png` | Kibana | Discover sur la vue « Features par IP ». |
| `08_flink_vue_generale.png` | Flink | Vue générale : 3 jobs en cours, 1 TaskManager, 6 slots. |
| `09_flink_jobs_en_cours.png` | Flink | Les trois jobs (normalize, detect, cep) à l'état RUNNING. |
| `10_flink_job_1_normalisation.png` | Flink | Graphe du job 1, la normalisation. |
| `11_flink_job_2_detection_ml.png` | Flink | Graphe du job 2, la détection ML. |
| `12_flink_job_3_cep.png` | Flink | Graphe du job 3, les règles CEP. |
| `13_flink_checkpoints_cep.png` | Flink | Checkpoints du job 3. |
| `14_flink_taskmanagers.png` | Flink | Le TaskManager, avec ses 6 slots tous occupés. |
| `15_kafka_ui_tableau_de_bord.png` | Kafka UI | Tableau de bord du cluster `cyberstream`. |
| `16_kafka_ui_brokers.png` | Kafka UI | Un broker. Les 81 partitions sont en ligne et aucune réplique n'est désynchronisée. |
| `17_kafka_ui_topics.png` | Kafka UI | Liste des topics. |
| `18_kafka_ui_messages_alerts.png` | Kafka UI | Derniers messages du topic `alerts`, du plus récent au plus ancien. |
| `19_kafka_ui_consumers.png` | Kafka UI | Groupes de consommateurs : cs-normalize, cs-detect, cs-cep, cs-cep-alerts et cs-indexer. |
| `20_prometheus_cibles.png` | Prometheus | Cibles de collecte : flink, kafka, cyberstream-api et cadvisor. |
| `21_prometheus_latence_alertes_p95.png` | Prometheus | p95 de la latence des alertes. |
| `22_prometheus_debit_alertes.png` | Prometheus | Débit d'alertes sur 45 min. |
| `23_api_documentation.png` | API FastAPI | Documentation interactive (`/docs`). |

## Pour lire les captures

**Pic de latence vers 03 h 00 (captures 04 et 21).** Le p95 y monte à environ 58 s, mais ce n'est pas un retard de détection. Le pic vient du test d'intégration :

- R3 et R6 tournent sur des fenêtres glissantes, qui réémettent la même détection à chaque glissement ;
- la métrique mesure chaque réémission depuis l'horodatage de l'alerte. Pour une même détection R3, la première émission arrive en 4,5 s et la sixième en 31,5 s ;
- `histogram_quantile` interpole ensuite dans le seau 30–60 s, ce qui porte le p95 vers 58 s.

**Compteur « Incidents ouverts » (capture 02).** Il compte tous les incidents non clos accumulés pendant les essais en local, démos et tests compris.

**Adresses IP.**

- 172.30.0.x : machines du labo, dont l'attaquant (172.30.0.66), l'application web DVWA (172.30.0.11) et le serveur SSH (172.30.0.10).
- 10.98.x.x et 10.99.x.x : adresses fictives des tests d'intégration.
