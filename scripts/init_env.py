"""Crée .env à partir de .env.example et génère les secrets manquants (bibliothèque standard seule).

    python scripts/init_env.py            # Windows : py -3 scripts/init_env.py

* .env absent : copié depuis .env.example.
* Valeurs VIDES (ou « change-me ») remplies au hasard : SOC_TOKEN_SECRET et SOC_RESPONSE_SECRET
  (64 caractères), SOC_ANALYST_PASSWORD, SOC_VIEWER_PASSWORD et GRAFANA_ADMIN_PASSWORD
  (16 caractères). Grafana ne lit ce mot de passe qu'à sa première initialisation : sur une
  installation existante, le changer dans .env ne change pas celui de Grafana.
* Une valeur déjà renseignée n'est jamais modifiée : relancer le script ne change rien.

Les mots de passe ne sont pas affichés : les lire dans .env (fichier non versionné).
"""
from __future__ import annotations

import secrets
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATED = {
    "SOC_TOKEN_SECRET": lambda: secrets.token_urlsafe(48),
    "SOC_RESPONSE_SECRET": lambda: secrets.token_urlsafe(48),
    "SOC_ANALYST_PASSWORD": lambda: secrets.token_urlsafe(12),
    "SOC_VIEWER_PASSWORD": lambda: secrets.token_urlsafe(12),
    "GRAFANA_ADMIN_PASSWORD": lambda: secrets.token_urlsafe(12),
}
PLACEHOLDERS = {"", "change-me"}


def main(env: Path = ROOT / ".env", example: Path = ROOT / ".env.example") -> int:
    if not env.exists():
        shutil.copyfile(example, env)
        print(f"{env.name} créé depuis {example.name}")
    lines = env.read_text(encoding="utf-8").splitlines()
    filled = []
    for i, line in enumerate(lines):
        key, sep, value = line.partition("=")
        if sep and key.strip() in GENERATED and value.strip() in PLACEHOLDERS:
            lines[i] = f"{key.strip()}={GENERATED[key.strip()]()}"
            filled.append(key.strip())
    env.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if filled:
        print("Valeurs générées dans .env : " + ", ".join(filled))
        print("Identifiants de la console : SOC_ANALYST_USER / SOC_ANALYST_PASSWORD dans .env")
    else:
        print(".env déjà complet : rien à faire")
    return 0


if __name__ == "__main__":
    sys.exit(main(*(Path(a) for a in sys.argv[1:3])))
