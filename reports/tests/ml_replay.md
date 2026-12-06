# Validation en direct du ML (rejeu étiqueté)

Série 165, modèles `20261206-015107`, seuils du classifieur (low / high) : DoS 0.913 / 0.982, DDoS 0.903 / 0.951, PortScan 0.619 / 0.9, BruteForce 0.924 / 0.924, WebAttack 0.6 / 0.9, Bot 0.602 / 0.9 ; seuil AE 0.7494.
210 flux du jeu de test, une IP source par flux, envoyés sur `raw-netflow`.

**Accord flux par flux entre Flink et l'évaluation hors ligne : 210/210**.

| Classe réelle | Flux | Alertés en direct | Bon type | Alertes attendues (hors ligne) |
|---|---|---|---|---|
| Bot | 30 | 18 | 18 | 18 |
| BruteForce | 30 | 26 | 26 | 26 |
| DDoS | 30 | 30 | 30 | 30 |
| DoS | 30 | 27 | 26 | 27 |
| Normal | 30 | 0 | 0 | 0 |
| PortScan | 30 | 24 | 23 | 24 |
| WebAttack | 30 | 25 | 25 | 25 |
