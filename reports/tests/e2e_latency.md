# Latence de bout en bout (P1.5)

Chemin : raw-web -> normalize -> CEP R5 -> alerts -> API -> WebSocket.

| Charge de fond visée | tenue | Sondes | Reçues | p50 | p95 | max |
|---|---|---|---|---|---|---|
| 0/s | 0.0/s | 20 | 20 | 0.044 s | 0.103 s | 0.139 s |
| 500/s | 499.9/s | 20 | 20 | 0.164 s | 0.19 s | 0.194 s |
| 2000/s | 1999.5/s | 20 | 20 | 0.104 s | 0.134 s | 0.139 s |

Objectif < 5 s, sans perte : **atteint**.
