# Couverture de détection (série 16, 190 s d'observation)

## Faux positifs

- Labo (générateur bénin 172.30.0.20 et cibles) : 28 alerte(s) {'172.30.0.10 classifier:PortScan': 3, '172.30.0.11 classifier+autoencoder:PortScan': 4, '172.30.0.11 classifier+autoencoder:DDoS': 4, '172.30.0.11 autoencoder:Anomaly': 4, '172.30.0.11 classifier+autoencoder:WebAttack': 7, '172.30.0.11 classifier:PortScan': 3, '172.30.0.11 classifier+autoencoder:Bot': 3}
- Flux Normal rejoués : 6000 flux, 217 alerte(s) {'classifier:BruteForce': 67, 'autoencoder:Anomaly': 28, 'classifier:WebAttack': 61, 'classifier:Bot': 29, 'classifier:DoS': 14, 'classifier:PortScan': 18}

## Scénarios

| # | Scénario | Attendu | Alertes / campagnes | Verdict |
|---|---|---|---|---|
| A3.1 | requête légitime : recherche « union select committee » | clean | cep:WebAttack×1 ; campagne asset:172.30.0.11 | faux positif |
| A3.2 | requête légitime : titre « sleep(8 hours) » | clean | cep:WebAttack×1 ; campagne asset:172.30.0.11 | faux positif |
| A3.3 | requête légitime : aide « alert(user) » | clean | cep:WebAttack×1 ; campagne asset:172.30.0.11 | faux positif |
| A3.4 | requête légitime : nom avec apostrophe « O'Neil » | clean | — | OK (aucune alerte) |
| A3.5 | requête légitime : formulaire « drop table tennis » | clean | cep:WebAttack×1 ; campagne asset:172.30.0.11 | faux positif |
| B1 | force brute lente : 15 échecs SSH en 60 s (R1 exige 20) | blind | cep:AuthFailures×1 ; campagne asset:172.30.0.10, account:admin@172.30.0.10 | angle mort confirmé |
| B2 | force brute distribuée : 10 IP × 5 échecs sur « admin » | detect | — ; campagne asset:172.30.0.10, account:admin@172.30.0.10 | détectée |
| B3 | SQLi double encodage URL (%2527 OR 1=1) | blind | — | angle mort confirmé |
| B4 | SQLi avec commentaires (1'/**/OR/**/'1'='1) | blind | — | angle mort confirmé |
| B5 | SQLi casse mélangée (UnIoN SeLeCt) | detect | cep:WebAttack×1 ; campagne asset:172.30.0.11 | détectée |
| B6 | XSS sans balise script (<svg/onload=alert(1)>) | detect | cep:WebAttack×1 ; campagne asset:172.30.0.11 | détectée |
| B7 | traversée de répertoire (../../etc/passwd) | blind | — | angle mort confirmé |
| B8 | injection de commande (;cat /etc/passwd) | blind | — | angle mort confirmé |
| B9 | scan sous le seuil : 40 ports en 30 s (R3 exige 50) | blind | — | angle mort confirmé |
| B10 | scan réparti : 5 IP × 20 ports sur la même cible | blind | — | angle mort confirmé |
| B11 | DoS HTTP sous le seuil : 900 requêtes en 10 s (R6 exige 1000) | blind | — | angle mort confirmé |
| B12 | outil offensif reconnu par son agent (sqlmap), requête anodine | blind | — | angle mort confirmé |
