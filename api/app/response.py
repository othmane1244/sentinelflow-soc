"""Réponse semi-automatique aux incidents (P2.4) : le modèle commun à l'API et au responder.

Cycle d'une action (blocage de l'IP source sur l'actif visé) :

    proposée ──(analyste : approve)──► approuvée ──(responder + pare-feu)──► exécutée ──► expirée
        │                                   │                                   │
        └──(analyste : reject)──► rejetée   └──► échouée                        └──(revoke)──► levée

* Rien n'est exécuté sans la décision d'un analyste authentifié (rôle « analyst »).
* Chaque décision et chaque résultat est un événement du topic Kafka « response-actions »
  (journal d'audit : qui, quoi, quand, pourquoi), signé HMAC-SHA256 avec
  SOC_RESPONSE_SECRET : un message injecté dans Kafka sans le secret est ignoré.
* Le responder refuse les cibles protégées (infrastructure du SOC, cibles du labo,
  boucle locale) et borne la durée d'un blocage (MAX_TTL_S).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import time
from typing import Optional

TOPIC = "response-actions"
ALLOWED_ACTIONS = {"block_ip"}
DEFAULT_TTL_S = 3600
MAX_TTL_S = 24 * 3600
# Jamais bloquées : les actifs eux-mêmes, le générateur bénin, la boucle locale, le lien local.
DEFAULT_PROTECTED = "172.30.0.10/32,172.30.0.11/32,172.30.0.20/32,127.0.0.0/8,169.254.0.0/16,::1/128"


def secret() -> bytes:
    value = os.getenv("SOC_RESPONSE_SECRET", "")
    return value.encode() if len(value) >= 32 else b""


def action_id(incident_id: str, action: str, target: str, asset: str) -> str:
    return hashlib.sha1(f"{incident_id}|{action}|{target}|{asset}".encode()).hexdigest()[:12]


def _canonical(event: dict) -> bytes:
    return json.dumps({k: v for k, v in event.items() if k != "sig"}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False).encode()


def sign(event: dict, key: Optional[bytes] = None) -> dict:
    key = secret() if key is None else key
    if not key:
        raise RuntimeError("SOC_RESPONSE_SECRET absent (32 caractères minimum) : réponse désactivée")
    return {**event, "sig": hmac.new(key, _canonical(event), hashlib.sha256).hexdigest()}


def verify(event: dict, key: Optional[bytes] = None) -> bool:
    key = secret() if key is None else key
    sig = event.get("sig")
    if not key or not isinstance(sig, str):
        return False
    return hmac.compare_digest(sig, hmac.new(key, _canonical(event), hashlib.sha256).hexdigest())


def protected_networks() -> list:
    nets = []
    for item in os.getenv("SOC_PROTECTED_CIDRS", DEFAULT_PROTECTED).split(","):
        try:
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            continue
    return nets


def check_target(target: str, nets: Optional[list] = None) -> Optional[str]:
    """Raison du refus, ou None si l'IP peut être bloquée."""
    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        return "adresse IP invalide"
    for net in nets if nets is not None else protected_networks():
        if addr.version == net.version and addr in net:
            return f"cible protégée ({net})"
    return None


class ResponseStore:
    """Dernier état connu de chaque action, reconstruit depuis le journal Kafka."""

    def __init__(self) -> None:
        self.actions: dict[str, dict] = {}

    def apply(self, event: dict) -> Optional[dict]:
        aid = event.get("action_id")
        if not aid:
            return None
        state = self.actions.setdefault(aid, {"action_id": aid, "history": []})
        for key in ("incident_id", "action", "target", "asset", "ttl_s"):
            if event.get(key) is not None:
                state[key] = event[key]
        kind = event.get("kind")
        if kind == "decision":
            state["status"] = {"approve": "approved", "reject": "rejected", "revoke": "revoking"}.get(
                event.get("decision"), state.get("status"))
            state["decided_by"] = event.get("by")
        elif kind == "result":
            state["status"] = event.get("status")
            state["detail"] = event.get("detail", "")
            if event.get("expires_at"):
                state["expires_at"] = event["expires_at"]
        state["updated_at_ms"] = event.get("at_ms")
        state["history"] = (state["history"] + [{
            "kind": kind, "status": state.get("status"), "by": event.get("by", "responder"),
            "at_ms": event.get("at_ms"), "note": event.get("note") or event.get("detail", "")}])[-20:]
        if len(self.actions) > 5000:
            self.actions.pop(next(iter(self.actions)))
        return state

    def for_incident(self, incident_id: str, proposals: list[dict]) -> list[dict]:
        out = []
        for p in proposals:
            aid = action_id(incident_id, p["action"], p["target"], p["asset"])
            state = self.actions.get(aid, {})
            refused = check_target(p["target"])
            out.append({**p, "action_id": aid, "incident_id": incident_id,
                        "status": state.get("status", "unavailable" if refused else "proposed"),
                        "refused_reason": refused, "detail": state.get("detail", ""),
                        "expires_at": state.get("expires_at"), "history": state.get("history", [])})
        return out


def decision_event(incident_id: str, proposal: dict, decision: str, by: str, note: str = "",
                   ttl_s: int = DEFAULT_TTL_S) -> dict:
    return sign({
        "kind": "decision", "decision": decision,
        "action_id": action_id(incident_id, proposal["action"], proposal["target"], proposal["asset"]),
        "incident_id": incident_id, "action": proposal["action"], "target": proposal["target"],
        "asset": proposal["asset"], "ttl_s": max(60, min(int(ttl_s), MAX_TTL_S)),
        "by": by, "note": note[:500], "at_ms": int(time.time() * 1000),
    })


def result_event(decision: dict, status: str, detail: str = "", expires_at: Optional[int] = None) -> dict:
    return sign({
        "kind": "result", "status": status, "detail": detail[:500], "action_id": decision["action_id"],
        "incident_id": decision.get("incident_id"), "action": decision.get("action"),
        "target": decision.get("target"), "asset": decision.get("asset"), "expires_at": expires_at,
        "by": "responder", "at_ms": int(time.time() * 1000),
    })
