# Comparaison des classifieurs (jeu de test)

| Modèle | Macro-F1 | F1 pondéré | Inférence (µs/flux) |
|---|---|---|---|
| XGBoost | 0.8247 | 0.9863 | 19 |
| Random Forest | 0.6011 | 0.9714 | 24741 |
| MLP | 0.7606 | 0.9683 | 30 |

F1 par classe :

| Modèle | Normal | DoS | DDoS | PortScan | BruteForce | WebAttack | Bot |
|---|---|---|---|---|---|---|---|
| XGBoost | 0.993 | 0.924 | 0.996 | 0.303 | 0.938 | 0.946 | 0.673 |
| Random Forest | 0.978 | 0.919 | 0.996 | 0.271 | 0.897 | 0.127 | 0.019 |
| MLP | 0.985 | 0.806 | 0.997 | 0.226 | 0.921 | 0.814 | 0.575 |
