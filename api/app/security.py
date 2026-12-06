"""Authentification et autorisation de l'API SOC (P1.4).

Comptes (variables d'environnement, fichier .env non versionné) :
    SOC_ANALYST_USER / SOC_ANALYST_PASSWORD   rôle « analyst » : lecture + statuts + réponses
    SOC_VIEWER_USER  / SOC_VIEWER_PASSWORD    rôle « viewer »  : lecture seule
Un compte sans mot de passe est désactivé (on ne se connecte jamais avec un secret vide).

Jeton : JSON {sub, role, exp} signé HMAC-SHA256 avec SOC_TOKEN_SECRET (base64url), valable
SOC_TOKEN_TTL_S secondes (8 h). Sans secret configuré, un secret aléatoire est tiré au
démarrage : les sessions sont alors perdues à chaque redémarrage de l'API.

Mots de passe : jamais stockés en clair en mémoire après le démarrage ; empreinte PBKDF2
(sha256, 200 000 itérations, sel aléatoire), comparaison en temps constant.

Force brute : après MAX_FAILURES échecs en LOCK_WINDOW_S pour un même compte ou une même
adresse, nouvelle tentative refusée (429) pendant LOCK_S. nginx limite aussi le débit de
/api/auth/login par IP cliente réelle.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger("cyberstream.security")

ROLES = {"viewer": 1, "analyst": 2}
TOKEN_TTL_S = int(os.getenv("SOC_TOKEN_TTL_S", str(8 * 3600)))
MAX_FAILURES = 5
LOCK_WINDOW_S = 300
LOCK_S = 300
PBKDF2_ITERATIONS = 200_000


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str, salt: Optional[bytes] = None) -> tuple[bytes, bytes]:
    salt = salt or secrets.token_bytes(16)
    return salt, hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)


@dataclass
class User:
    name: str
    role: str
    salt: bytes
    digest: bytes


class Auth:
    def __init__(self, env: Optional[dict] = None) -> None:
        env = os.environ if env is None else env
        secret = env.get("SOC_TOKEN_SECRET", "")
        if len(secret) < 32:
            log.warning("SOC_TOKEN_SECRET absent ou trop court : secret aléatoire, "
                        "les sessions ne survivront pas à un redémarrage")
            secret = secrets.token_hex(32)
        self.secret = secret.encode()
        self.users: dict[str, User] = {}
        for prefix, role in (("SOC_ANALYST", "analyst"), ("SOC_VIEWER", "viewer")):
            name = env.get(f"{prefix}_USER", "analyste" if role == "analyst" else "lecteur")
            password = env.get(f"{prefix}_PASSWORD", "")
            if not password:
                log.warning("compte %s désactivé : %s_PASSWORD absent", name, prefix)
                continue
            salt, digest = hash_password(password)
            self.users[name] = User(name, role, salt, digest)
        self.failures: dict[str, list[float]] = {}
        # empreinte factice : un compte inconnu coûte le même temps qu'un compte existant
        self._dummy = hash_password(secrets.token_hex(8))

    # -- connexion -------------------------------------------------------------
    def locked(self, *keys: str) -> bool:
        now = time.time()
        for key in keys:
            recent = [t for t in self.failures.get(key, []) if now - t < max(LOCK_WINDOW_S, LOCK_S)]
            self.failures[key] = recent
            if len(recent) >= MAX_FAILURES and now - recent[-1] < LOCK_S:
                return True
        return False

    def _fail(self, *keys: str) -> None:
        for key in keys:
            self.failures.setdefault(key, []).append(time.time())
        if len(self.failures) > 10_000:           # mémoire bornée
            for key in list(self.failures)[:5_000]:
                del self.failures[key]

    def login(self, username: str, password: str, client: str) -> Optional[dict]:
        """Renvoie {token, role, expires_at} ; None si refusé. Lève PermissionError si verrouillé."""
        keys = (f"user:{username}", f"ip:{client}")
        if self.locked(*keys):
            raise PermissionError("trop d'échecs, réessayer plus tard")
        user = self.users.get(username)
        salt, expected = (user.salt, user.digest) if user else self._dummy
        _, digest = hash_password(password, salt)
        if user is None or not hmac.compare_digest(digest, expected):
            self._fail(*keys)
            log.warning("connexion refusée pour %r depuis %s", username[:64], client)
            return None
        self.failures.pop(keys[0], None)
        log.info("connexion de %s (%s) depuis %s", user.name, user.role, client)
        return self.issue(user.name, user.role)

    # -- jetons ----------------------------------------------------------------
    def issue(self, name: str, role: str, ttl_s: int = TOKEN_TTL_S) -> dict:
        exp = int(time.time()) + ttl_s
        payload = _b64(json.dumps({"sub": name, "role": role, "exp": exp}, separators=(",", ":")).encode())
        sig = _b64(hmac.new(self.secret, payload.encode(), hashlib.sha256).digest())
        return {"token": f"{payload}.{sig}", "role": role, "user": name, "expires_at": exp}

    def verify(self, token: str) -> Optional[dict]:
        try:
            payload, sig = token.split(".", 1)
            expected = _b64(hmac.new(self.secret, payload.encode(), hashlib.sha256).digest())
            if not hmac.compare_digest(sig, expected):
                return None
            claims = json.loads(_unb64(payload))
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            return None
        if claims.get("exp", 0) < time.time() or claims.get("role") not in ROLES:
            return None
        # un compte supprimé ou dont le rôle a changé perd ses jetons
        user = self.users.get(claims.get("sub", ""))
        if user is None or user.role != claims["role"]:
            return None
        return claims

    @staticmethod
    def allows(claims: dict, role: str) -> bool:
        return ROLES.get(claims.get("role", ""), 0) >= ROLES[role]
