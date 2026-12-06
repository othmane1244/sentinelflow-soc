"""Explication des alertes et playbook de réponse (P2.3).

Pour chaque alerte : POURQUOI elle s'est déclenchée (règle et seuil, ou décision du
modèle), QUELLES PREUVES la justifient (événements, mesures) et QUOI FAIRE. Pour chaque
incident : synthèse des alertes, actions recommandées triées par priorité, et actions
automatisables proposées à l'analyste (blocage d'IP, voir response.py).

Les seuils affichés viennent des mêmes variables d'environnement que le job CEP.
"""
from __future__ import annotations

import os

THRESHOLDS = {
    "R1": int(os.getenv("R1_FAILED", "20")),
    "R1b": int(os.getenv("R1B_FAILED", "3")),
    "R2": int(os.getenv("R2_FAILED", "20")),
    "R3": int(os.getenv("R3_PORTS", "50")),
    "R6": int(os.getenv("R6_REQUESTS", "1000")),
}

# Actions recommandées par type (priorité décroissante). « auto » : proposée au blocage.
PLAYBOOK: dict[str, list[tuple[str, bool]]] = {
    "AccountCompromise": [
        ("Désactiver le compte {user} et fermer ses sessions SSH ouvertes", False),
        ("Bloquer l'IP source {src_ip} sur {dst_ip}", True),
        ("Réinitialiser le mot de passe, imposer une clé SSH ou une MFA", False),
        ("Examiner les commandes exécutées depuis la connexion (auth.log, historique shell)", False),
    ],
    "BruteForce": [
        ("Bloquer l'IP source {src_ip} sur {dst_ip}", True),
        ("Vérifier qu'aucune connexion réussie n'a suivi (règle R2)", False),
        ("Activer fail2ban ou une limitation de tentatives sur sshd", False),
    ],
    "AuthFailures": [
        ("Surveiller : échecs sous le seuil de R1 ; agir si une campagne se forme", False),
    ],
    "PortScan": [
        ("Bloquer l'IP source {src_ip} si elle n'est pas un scanner autorisé", True),
        ("Vérifier les services exposés sur {dst_ip} et fermer les ports inutiles", False),
    ],
    "WebAttack": [
        ("Bloquer l'IP source {src_ip} sur {dst_ip} (ou règle WAF)", True),
        ("Vérifier les journaux de la base de données et de l'application", False),
        ("Corriger le code vulnérable : requêtes paramétrées, échappement des sorties", False),
    ],
    "ScanThenExploit": [
        ("Bloquer l'IP source {src_ip} sur {dst_ip}", True),
        ("Traiter comme une intrusion probable : vérifier l'intégrité de {dst_ip}", False),
        ("Corriger la vulnérabilité exploitée (voir l'alerte WebAttack liée)", False),
    ],
    "DoS": [
        ("Bloquer ou limiter le débit de {src_ip} sur {dst_ip}", True),
        ("Vérifier la disponibilité du service ; activer une limitation de débit en amont", False),
    ],
    "DDoS": [
        ("Activer la protection anti-DDoS en amont ; bloquer les sources principales", True),
        ("Vérifier la disponibilité du service", False),
    ],
    "Bot": [
        ("Isoler la machine {src_ip} : elle se comporte comme un bot", True),
        ("Rechercher le logiciel malveillant sur {src_ip}", False),
    ],
    "Anomaly": [
        ("Analyser les flux de {src_ip} : comportement inhabituel, non classé", False),
    ],
}


def _f(value, digits: int = 3) -> str:
    try:
        return f"{float(value):.{digits}g}"
    except (TypeError, ValueError):
        return str(value)


def explain_alert(alert: dict) -> dict:
    d = alert.get("details") or {}
    rule = d.get("rule")
    src, dst = alert.get("src_ip"), alert.get("dst_ip")
    evidence = [f"événement {e}" for e in (alert.get("evidence") or [])[:5]]
    if rule == "R1":
        why = (f"{d.get('failures')} échecs d'authentification SSH en moins de 60 s depuis {src} "
               f"(seuil R1 : {THRESHOLDS['R1']}).")
        evidence.append(f"compte visé : {d.get('user') or 'inconnu'}")
    elif rule == "R1b":
        why = (f"{d.get('failures')} échecs SSH en 30 s depuis {src} : sous le seuil de R1, "
               f"retenu pour la corrélation (seuil R1b : {THRESHOLDS['R1b']}).")
        evidence.append(f"compte visé : {d.get('user') or 'inconnu'}")
    elif rule == "R2":
        why = (f"{d.get('failures')} échecs SSH puis une connexion RÉUSSIE au compte "
               f"{d.get('user') or '?'} en moins de 5 min (seuil R2 : {THRESHOLDS['R2']} échecs).")
        evidence.append("séquence échecs → succès sur le même compte, même IP")
    elif rule == "R3":
        why = (f"{d.get('distinct_ports')} ports distincts contactés en 30 s par {src} "
               f"(seuil R3 : {THRESHOLDS['R3']}).")
    elif rule == "R4":
        how = "règle R3" if d.get("scan_detector") == "cep" else \
            f"classifieur, probabilité {_f(d.get('scan_score'))}"
        why = (f"{src} a scanné le réseau ({how}) puis attaqué l'application web en moins de 10 min.")
        evidence += [f"alerte de scan {d.get('scan_alert')}", f"alerte web {d.get('web_alert')}"]
    elif rule == "R5":
        why = f"La requête HTTP contient une signature {d.get('signature')}."
        evidence.append(f"chemin : {str(d.get('path', ''))[:200]}")
        if d.get("status"):
            evidence.append(f"réponse HTTP {d.get('status')}")
    elif rule == "R6":
        why = (f"{d.get('requests')} requêtes HTTP en 10 s depuis {src} "
               f"(seuil R6 : {THRESHOLDS['R6']}).")
    elif "class" in d:
        parts = []
        if "classifier" in (alert.get("detector") or ""):
            parts.append(f"le classifieur reconnaît un flux « {d.get('class')} » avec une probabilité "
                         f"de {_f(d.get('probability'))}")
        if "autoencoder" in (alert.get("detector") or ""):
            parts.append(f"l'autoencodeur reconstruit mal ce flux (erreur {_f(d.get('ae_error'))}, "
                         "au-dessus du seuil appris sur le trafic normal)")
        why = (" ; ".join(parts) or "décision du modèle").capitalize() + "."
        evidence.append(f"port de destination {d.get('dst_port') or '?'}, source {d.get('source', '?')}")
        evidence.append("une alerte ML par IP, type et minute : les flux suivants sont dans events-*")
    else:
        why = f"Alerte {alert.get('type')} du détecteur {alert.get('detector')}."
    context = {"src_ip": src, "dst_ip": dst or "la cible", "user": d.get("user") or "visé"}
    actions = [text.format(**context) for text, _ in PLAYBOOK.get(alert.get("type") or "", [])]
    return {"why": why, "evidence": evidence, "recommended": actions}


def explain_incident(incident: dict) -> dict:
    """Synthèse d'un incident (dictionnaire de Incident.to_dict())."""
    types = incident.get("types") or {}
    alerts = incident.get("alerts") or []
    # Les alertes d'un incident sont des résumés sans IP source, qui est la clé de
    # l'incident : sans elle, l'explication affichait « depuis None » (constaté en démo).
    latest = {**alerts[0], "src_ip": incident.get("src_ip")} if alerts else {}
    user = next(((a.get("details") or {}).get("user") for a in alerts if (a.get("details") or {}).get("user")),
                None)
    dst = (incident.get("dst_ips") or ["la cible"])[0]
    context = {"src_ip": incident.get("src_ip"), "dst_ip": dst, "user": user or "visé"}
    seen, recommended = set(), []
    # les types les plus graves d'abord
    order = ["AccountCompromise", "ScanThenExploit", "WebAttack", "BruteForce", "DDoS", "DoS", "Bot",
             "PortScan", "AuthFailures", "Anomaly"]
    for t in sorted(types, key=lambda t: order.index(t) if t in order else len(order)):
        for text, _auto in PLAYBOOK.get(t, []):
            line = text.format(**context)
            if line not in seen:
                seen.add(line)
                recommended.append(line)
    summary = f"{incident.get('count')} alerte(s) depuis {incident.get('src_ip')} : " + ", ".join(
        f"{t} ×{n}" for t, n in types.items())
    if incident.get("progression"):
        summary += ". Progression dans la kill chain : " + " → ".join(incident.get("kill_chain") or [])
    if incident.get("campaigns"):
        summary += f". Fait partie de {len(incident['campaigns'])} campagne(s) multi-sources"
    ti = incident.get("threat_intel") or {}
    if ti.get("ip"):
        hit = ti["ip"]
        summary += (f". IP source connue de la threat intelligence ({hit.get('source')} : "
                    f"{hit.get('category')}, confiance {hit.get('confidence')})")
    for hit in ti.get("domains") or []:
        summary += (f". Domaine {hit.get('matched')} connu ({hit.get('source')} : {hit.get('category')}, "
                    f"confiance {hit.get('confidence')})")
    return {"summary": summary + ".", "latest": explain_alert(latest) if latest else None,
            "recommended": recommended}


def auto_actions(incident: dict) -> list[dict]:
    """Actions automatisables proposées (blocage de l'IP source sur chaque cible touchée)."""
    if not any(auto for t in (incident.get("types") or {}) for _, auto in PLAYBOOK.get(t, [])):
        return []
    return [{"action": "block_ip", "target": incident.get("src_ip"), "asset": dst}
            for dst in (incident.get("dst_ips") or [])]
