# Couverture de détection (série 18, 186 s d'observation)

## Faux positifs

- Labo (générateur bénin 172.30.0.20 et cibles) : 0 alerte(s) 
- Flux Normal rejoués : 6000 flux, 7 alerte(s) {'classifier:DoS': 3, 'classifier:DDoS': 2, 'classifier:PortScan': 1, 'classifier:Bot': 1}

## Scénarios

| # | Scénario | Attendu | Alertes / campagnes | Verdict |
|---|---|---|---|---|
| A3.1 | requête légitime : recherche « union select committee » | clean | — | OK (aucune alerte) |
| A3.2 | requête légitime : titre « sleep(8 hours) » | clean | — | OK (aucune alerte) |
| A3.3 | requête légitime : aide « alert(user) » | clean | — | OK (aucune alerte) |
| A3.4 | requête légitime : nom avec apostrophe « O'Neil » | clean | — | OK (aucune alerte) |
| A3.5 | requête légitime : formulaire « drop table tennis » | clean | — | OK (aucune alerte) |
| B1 | force brute lente : 15 échecs SSH en 60 s (R1 exige 20) | blind | cep:AuthFailures×1 ; campagne asset:172.30.0.10, account:admin@172.30.0.10 | angle mort confirmé |
| B2 | force brute distribuée : 10 IP × 5 échecs sur « admin » | detect | — ; campagne asset:172.30.0.10, account:admin@172.30.0.10 | détectée |
| B3 | SQLi double encodage URL (%2527 OR 1=1) | detect | cep:WebAttack×1 ; campagne asset:172.30.0.11 | détectée |
| B4 | SQLi avec commentaires (1'/**/OR/**/'1'='1) | detect | cep:WebAttack×1 ; campagne asset:172.30.0.11 | détectée |
| B5 | SQLi casse mélangée (UnIoN SeLeCt) | detect | cep:WebAttack×1 ; campagne asset:172.30.0.11 | détectée |
| B6 | XSS sans balise script (<svg/onload=alert(1)>) | detect | cep:WebAttack×1 ; campagne asset:172.30.0.11 | détectée |
| B7 | traversée de répertoire (../../etc/passwd) | detect | cep:WebAttack×1 ; campagne asset:172.30.0.11 | détectée |
| B8 | injection de commande (;cat /etc/passwd) | detect | cep:WebAttack×1 ; campagne asset:172.30.0.11 | détectée |
| B9 | scan sous le seuil : 40 ports en 30 s (R3 exige 50) | blind | — | angle mort confirmé |
| B10 | scan réparti : 5 IP × 20 ports sur la même cible | blind | — | angle mort confirmé |
| B11 | DoS HTTP sous le seuil : 900 requêtes en 10 s (R6 exige 1000) | blind | — | angle mort confirmé |
| B12 | outil offensif reconnu par son agent (sqlmap), requête anodine | blind | — | angle mort confirmé |
