# Découpage aléatoire contre découpage chronologique

Mêmes 1,450,945 flux, même XGBoost, même prétraitement : seul le découpage change.

| Découpage | Macro-F1 | F1 pondéré | Normal | DoS | DDoS | PortScan | BruteForce | WebAttack | Bot |
|---|---|---|---|---|---|---|---|---|---|
| aléatoire (fuite temporelle) | 0.9444 | 0.9978 | 0.999 | 0.992 | 0.999 | 0.960 | 0.974 | 0.957 | 0.730 |
| chronologique (retenu) | 0.8247 | 0.9863 | 0.993 | 0.924 | 0.997 | 0.303 | 0.939 | 0.946 | 0.673 |

Le découpage aléatoire surestime le macro-F1 de **+0.1197** : il mesure la capacité à reconnaître des flux quasi identiques à ceux de l'entraînement, pas à détecter la suite d'une attaque.
