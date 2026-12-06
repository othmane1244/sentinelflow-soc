"""Signatures d'attaques web appliquées au chemin HTTP décodé (règle R5).

L'étiquetage se fait dans le job de normalisation : le job CEP n'a plus qu'un
filtre SQL à appliquer (``http.signature IN (...)``, voir R5_SIGNATURES), et la
logique reste testable sans Flink.

Mise au point par la campagne P1.3 (tests/integration/test_detection_coverage.py) :
* normalisation avant recherche : décodage URL répété (double encodage %2527),
  commentaires SQL /**/ remplacés par un espace, espaces fusionnés ;
* motifs exigeant une vraie syntaxe SQL / JavaScript : « union select committee »,
  « sleep(8 hours) », « alert(user) » ou « drop table tennis; insert coin » ne sont
  plus des attaques, « UNION SELECT a,b FROM t », « SLEEP(5) », « alert(1) » le restent ;
* deux familles ajoutées : traversée de répertoire et injection de commande.
"""
from __future__ import annotations

import re
from typing import Optional
from urllib.parse import unquote_plus

SQLI_PATTERNS = [
    # union select suivi d'une liste, de NULL, d'un nombre, d'un FROM ou d'un commentaire
    r"\bunion (?:all |distinct )?select (?:[\w@'\"()*.]+ ?,|null\b|\d+\b|.*\bfrom\b|.*(?:--|#))",
    r"'\s*(?:or|and)\s+'?[\w]+'?\s*=\s*'?[\w]+",       # ' OR 1=1 / ' or 'a'='a
    r"\b(?:or|and)\s+\d+\s*=\s*\d+",                   # id=1 or 1=1
    r"\b(?:sleep|pg_sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)",       # SLEEP(5), pas « sleep(8 hours) »
    r"\bbenchmark\s*\(\s*\d+\s*,",
    r"\bwaitfor\s+delay\s+'",
    r"information_schema",
    r"\b(?:extractvalue|updatexml)\s*\(",
    r"\bconcat(?:_ws)?\s*\(.*0x[0-9a-f]{4,}",           # marqueurs de sqlmap
    r"(?:'|\d)\s*;\s*(?:drop\s+(?:table|database)|insert\s+into|update\s+\w+\s+set|delete\s+from)\b",
]

XSS_PATTERNS = [
    r"<\s*script",
    r"javascript\s*:",
    r"\bon(?:error|load|mouseover|click|focus|submit|toggle|animationstart)\s*=",
    r"<\s*(?:img|svg|iframe|body|object|embed|details)\b[^>]*>",
    r"document\.(?:cookie|location|write)",
    r"\b(?:alert|prompt|confirm)\s*\(\s*(?:\d+|['\"`]|document\b|window\b)",   # pas « alert(user) »
]

TRAVERSAL_PATTERNS = [
    r"(?:\.\.[/\\]){2,}",
    r"(?:^|[=/])(?:etc/(?:passwd|shadow|hosts)|proc/self/environ|windows/win\.ini|boot\.ini)\b",
    r"\b(?:php|file|expect|zip|data)://",
]

# séparateur de commande (pas le « & » des paramètres d'URL) puis une commande système
CMD_PATTERNS = [
    r"(?:;|\|\|?|&&|`|\$\()\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|nslookup|"
    r"chmod|rm|python3?|perl)\b",
]

SCANNER_AGENTS = ("sqlmap", "nikto", "nmap", "masscan", "hydra", "gobuster", "dirbuster", "wfuzz")

# Signatures qui déclenchent R5 (filtre du job CEP) ; « Scanner » reste un simple indice
R5_SIGNATURES = ("SQLi", "XSS", "Traversal", "CmdInjection")

_FLAGS = re.IGNORECASE
_RULES = [(name, re.compile("|".join(f"(?:{p})" for p in patterns), _FLAGS)) for name, patterns in (
    ("SQLi", SQLI_PATTERNS), ("XSS", XSS_PATTERNS), ("CmdInjection", CMD_PATTERNS),  # « ;cat /etc/passwd »
    ("Traversal", TRAVERSAL_PATTERNS))]                                                 # est une commande
_COMMENT = re.compile(r"/\*.*?\*/")
_SPACES = re.compile(r"\s+")


def normalize_path(path: str) -> str:
    """Décode jusqu'à 3 niveaux d'encodage URL, retire les commentaires SQL, fusionne les espaces."""
    for _ in range(3):
        decoded = unquote_plus(path)
        if decoded == path:
            break
        path = decoded
    path = _COMMENT.sub(" ", path)
    return _SPACES.sub(" ", path)


def web_signature(path: Optional[str], user_agent: Optional[str] = None) -> Optional[str]:
    """Renvoie « SQLi », « XSS », « Traversal », « CmdInjection », « Scanner » ou None.

    Les quatre premières déclenchent la règle R5 ; « Scanner » (agent utilisateur
    d'un outil offensif) est conservé comme indice dans Kibana.
    """
    if path:
        text = normalize_path(path)
        for name, rule in _RULES:
            if rule.search(text):
                return name
    if user_agent:
        agent = user_agent.lower()
        if any(tool in agent for tool in SCANNER_AGENTS):
            return "Scanner"
    return None
