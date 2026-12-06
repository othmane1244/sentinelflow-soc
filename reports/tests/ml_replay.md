# Validation en direct du ML (rejeu étiqueté)

Série 144, modèles `20261206-012023`, seuils du classifieur (low / high) : DoS 0.963 / 0.983, DDoS 0.877 / 0.963, PortScan 0.759 / 0.9, BruteForce 0.923 / 0.923, WebAttack 0.6 / 0.9, Bot 0.6 / 0.9 ; seuil AE 0.6339.
210 flux du jeu de test, une IP source par flux, envoyés sur `raw-netflow`.

**Accord flux par flux entre Flink et l'évaluation hors ligne : 210/210**.

| Classe réelle | Flux | Alertés en direct | Bon type | Alertes attendues (hors ligne) |
|---|---|---|---|---|
| Bot | 30 | 24 | 24 | 24 |
| BruteForce | 30 | 26 | 26 | 26 |
| DDoS | 30 | 30 | 30 | 30 |
| DoS | 30 | 25 | 24 | 25 |
| Normal | 30 | 0 | 0 | 0 |
| PortScan | 30 | 24 | 23 | 24 |
| WebAttack | 30 | 25 | 25 | 25 |
