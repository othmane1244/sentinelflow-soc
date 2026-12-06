"""Correspondance type d'alerte -> technique MITRE ATT&CK."""
from __future__ import annotations

MITRE: dict[str, tuple[str, str]] = {
    "DoS": ("T1499", "Endpoint Denial of Service"),
    "DDoS": ("T1498", "Network Denial of Service"),
    "PortScan": ("T1046", "Network Service Discovery"),
    "BruteForce": ("T1110", "Brute Force"),
    "AuthFailures": ("T1110", "Brute Force (échecs sous le seuil, corrélation)"),
    "AccountCompromise": ("T1078", "Valid Accounts (après T1110 Brute Force)"),
    "WebAttack": ("T1190", "Exploit Public-Facing Application"),
    "ScanThenExploit": ("T1190", "Exploit Public-Facing Application (après T1046)"),
    "Bot": ("T1071", "Application Layer Protocol"),
    "Anomaly": ("", "Comportement anormal (non classé)"),
}

# Tactiques affichées par la matrice de la console
TACTICS: dict[str, list[str]] = {
    "Discovery": ["T1046"],
    "Credential Access": ["T1110"],
    "Initial Access": ["T1190", "T1078"],
    "Command and Control": ["T1071"],
    "Impact": ["T1498", "T1499"],
}


def technique_for(alert_type: str) -> tuple[str, str]:
    return MITRE.get(alert_type, ("", alert_type))


def technique_url(technique: str) -> str:
    if not technique:
        return ""
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"
