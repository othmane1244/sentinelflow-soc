"""Score de risque par actif (P2.2).

Un actif est une IP de destination. Son inventaire (nom, criticité de 1 à 5) est dans
config/assets.json ; un actif absent de l'inventaire a la criticité DEFAULT_CRITICALITY.

    risque = min(100, criticité / 5 × Σ poids(gravité) × décroissance(âge) × facteurs)

* poids : low 5, medium 15, high 30, critical 50, pour chaque incident OUVERT visant
  l'actif (les incidents résolus ou classés faux positifs ne comptent plus) ;
* décroissance exponentielle, demi-vie HALF_LIFE_MIN minutes depuis la dernière alerte ;
* facteurs : × 1,5 si l'IP source est connue de la threat intelligence (confiance
  moyenne ou haute), × 1,3 si l'incident progresse dans la kill chain, × 1,3 s'il fait
  partie d'une campagne multi-sources.

Niveaux : < 25 faible, < 50 modéré, < 75 élevé, sinon critique.
"""
from __future__ import annotations

import json
import math
import os
import time
from pathlib import Path

WEIGHT = {"low": 5, "medium": 15, "high": 30, "critical": 50}
HALF_LIFE_MIN = float(os.getenv("RISK_HALF_LIFE_MIN", "30"))
DEFAULT_CRITICALITY = 2
CLOSED = ("resolved", "false_positive")


def load_assets(path: str | None = None) -> dict[str, dict]:
    p = Path(path or os.getenv("ASSETS_FILE", "/opt/cyberstream/config/assets.json"))
    if not p.exists():
        return {}
    return {a["ip"]: a for a in json.loads(p.read_text(encoding="utf-8")).get("assets", [])}


def level(score: float) -> str:
    return "faible" if score < 25 else "modéré" if score < 50 else "élevé" if score < 75 else "critique"


def asset_risk(incidents: list[dict], assets: dict[str, dict], now_ms: int | None = None) -> list[dict]:
    now_ms = now_ms or int(time.time() * 1000)
    by_asset: dict[str, list[tuple[float, dict]]] = {}
    for inc in incidents:
        if inc.get("status") in CLOSED:
            continue
        age_min = max(0.0, (now_ms - int(inc.get("last_seen_ms") or now_ms)) / 60000)
        contribution = WEIGHT.get(inc.get("severity"), 5) * math.pow(0.5, age_min / HALF_LIFE_MIN)
        ti = (inc.get("threat_intel") or {}).get("ip") or {}
        if ti.get("confidence") in ("medium", "high"):
            contribution *= 1.5
        if inc.get("progression"):
            contribution *= 1.3
        if inc.get("campaigns"):
            contribution *= 1.3
        for dst in inc.get("dst_ips") or []:
            by_asset.setdefault(dst, []).append((contribution, inc))
    rows = []
    for ip in set(by_asset) | set(assets):
        info = assets.get(ip, {})
        criticality = int(info.get("criticality", DEFAULT_CRITICALITY))
        contribs = sorted(by_asset.get(ip, []), key=lambda c: -c[0])
        score = min(100.0, criticality / 5 * sum(c for c, _ in contribs))
        rows.append({
            "ip": ip, "name": info.get("name", ip), "criticality": criticality,
            "score": round(score, 1), "level": level(score), "open_incidents": len(contribs),
            "top": [{"incident": inc["id"], "src_ip": inc["src_ip"], "type": inc["type"],
                     "severity": inc["severity"], "contribution": round(criticality / 5 * c, 1)}
                    for c, inc in contribs[:5]],
        })
    rows.sort(key=lambda r: (-r["score"], -r["criticality"], r["ip"]))
    return rows
