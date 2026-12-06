# Latence de bout en bout (P1.5)

Chemin : raw-web -> normalize -> CEP R5 -> alerts -> API -> WebSocket.

| Charge de fond visée | tenue | Sondes | Reçues | p50 | p95 | max |
|---|---|---|---|---|---|---|
| 5000/s | 4998.0/s | 15 | 15 | 0.099 s | 0.182 s | 0.208 s |

Objectif < 5 s, sans perte : **atteint**.
