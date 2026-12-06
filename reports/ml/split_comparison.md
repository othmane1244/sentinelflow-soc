# Découpage aléatoire contre découpage chronologique

Mêmes 1,450,945 flux, même XGBoost, même prétraitement : seul le découpage change.

| Découpage | Macro-F1 | F1 pondéré | Normal | DoS | DDoS | PortScan | BruteForce | WebAttack | Bot |
|---|---|---|---|---|---|---|---|---|---|
| aléatoire (fuite temporelle) | 0.9441 | 0.9976 | 0.999 | 0.992 | 0.999 | 0.963 | 0.973 | 0.953 | 0.730 |
| chronologique (retenu) | 0.8154 | 0.9862 | 0.993 | 0.923 | 0.996 | 0.300 | 0.937 | 0.946 | 0.613 |

Le découpage aléatoire surestime le macro-F1 de **+0.1287** : il mesure la capacité à reconnaître des flux quasi identiques à ceux de l'entraînement, pas à détecter la suite d'une attaque.
