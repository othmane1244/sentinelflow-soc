# Comparaison des classifieurs (jeu de test)

| Modèle | Macro-F1 | F1 pondéré | Inférence (µs/flux) |
|---|---|---|---|
| XGBoost | 0.8154 | 0.9862 | 21 |
| Random Forest | 0.6022 | 0.9718 | 28500 |
| MLP | 0.7501 | 0.9572 | 30 |

F1 par classe :

| Modèle | Normal | DoS | DDoS | PortScan | BruteForce | WebAttack | Bot |
|---|---|---|---|---|---|---|---|
| XGBoost | 0.993 | 0.923 | 0.996 | 0.300 | 0.937 | 0.946 | 0.613 |
| Random Forest | 0.979 | 0.916 | 0.996 | 0.264 | 0.902 | 0.142 | 0.016 |
| MLP | 0.980 | 0.728 | 0.995 | 0.190 | 0.925 | 0.825 | 0.608 |
