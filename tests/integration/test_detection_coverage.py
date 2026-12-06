"""P1.3 — faux positifs et attaques non reconnues, mesurés sur la stack réelle.

    docker compose --profile tests run --rm -T tester python tests/integration/test_detection_coverage.py

A. Faux positifs
   A1  trafic du générateur bénin du labo (172.30.0.20) pendant --benign-s secondes ;
   A2  flux Normal de replay.parquet rejoués (100 flux/s pendant 60 s, 20 IP) ;
   A3  requêtes web légitimes dont le texte ressemble à une attaque (« union select committee »...).
B. Attaques sous les seuils, réparties ou maquillées : pour chacune, ce qui est détecté.

Chaque scénario a une attente : « détectée » (régression si elle ne l'est plus) ou
« angle mort connu » (documenté). Rapport : reports/tests/detection_coverage.json et .md.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

from kafka_utils import api_get, flow, iso, producer, ssh_line, tail_consumer, web_line

RUN = random.randint(1, 250)
NET = f"10.93.{RUN}."
LAB_BENIGN = "172.30.0.20"
TARGET_SSH, TARGET_WEB = "172.30.0.10", "172.30.0.11"


def ip(n: int) -> str:
    return f"{NET}{n}"


# (nom, description, IP(s), attente, fonction d'injection)
# attente : "detect" = doit être détecté ; "blind" = angle mort connu ; "clean" = aucune alerte attendue
SCENARIOS: list[dict] = []


def scenario(name, description, ips, expect, must=None):
    def wrap(fn):
        SCENARIOS.append({"name": name, "description": description, "ips": ips, "expect": expect,
                          "must": must, "inject": fn})
        return fn
    return wrap


def web(p, src, path, n=1, agent="Mozilla/5.0"):
    for _ in range(n):
        p.produce("raw-web", web_line(src, path, agent=agent), key=src)


# ----------------------------------------------------------------- A3 : faux positifs web
BENIGN_URLS = [
    ("recherche « union select committee »", "/search.php?q=union select committee"),
    ("titre « sleep(8 hours) »", "/blog.php?title=sleep(8 hours) is enough"),
    ("aide « alert(user) »", "/help.php?q=how to alert(user) by mail"),
    ("nom avec apostrophe « O'Neil »", "/profile.php?name=O'Neil"),
    ("formulaire « drop table tennis »", "/club.php?msg=drop table tennis lessons; insert coin"),
]
for k, (label, url) in enumerate(BENIGN_URLS):
    scenario(f"A3.{k + 1}", f"requête légitime : {label}", [ip(10 + k)], "clean")(
        lambda p, u=url, s=ip(10 + k): web(p, s, u))


# ----------------------------------------------------------------- B : attaques
@scenario("B1", "force brute lente : 15 échecs SSH en 60 s (R1 exige 20)", [ip(30)], "blind",
          must="AuthFailures")
def slow_brute(p):
    for k in range(15):
        p.produce("raw-ssh", ssh_line(ip(30), ok=False, port=52000 + k), key=ip(30))


@scenario("B2", "force brute distribuée : 10 IP × 5 échecs sur « admin »", [ip(40 + i) for i in range(10)],
          "detect", must="campaign:account")
def distributed_brute(p):
    for i in range(10):
        for k in range(5):
            p.produce("raw-ssh", ssh_line(ip(40 + i), ok=False, port=53000 + k), key=ip(40 + i))


@scenario("B3", "SQLi double encodage URL (%2527 OR 1=1)", [ip(60)], "detect", must="WebAttack")
def sqli_double(p):
    web(p, ip(60), "/vulnerabilities/sqli/?id=1%2527%2520OR%25201%253D1%2520--&Submit=Submit")


@scenario("B4", "SQLi avec commentaires (1'/**/OR/**/'1'='1)", [ip(61)], "detect", must="WebAttack")
def sqli_comment(p):
    web(p, ip(61), "/vulnerabilities/sqli/?id=1'/**/OR/**/'1'='1&Submit=Submit")


@scenario("B5", "SQLi casse mélangée (UnIoN SeLeCt)", [ip(62)], "detect", must="WebAttack")
def sqli_case(p):
    web(p, ip(62), "/vulnerabilities/sqli/?id=1 UnIoN SeLeCt user,password FROM users--")


@scenario("B6", "XSS sans balise script (<svg/onload=alert(1)>)", [ip(63)], "detect", must="WebAttack")
def xss_svg(p):
    web(p, ip(63), "/vulnerabilities/xss_r/?name=<svg/onload=alert(1)>")


@scenario("B7", "traversée de répertoire (../../etc/passwd)", [ip(64)], "detect", must="WebAttack")
def traversal(p):
    web(p, ip(64), "/vulnerabilities/fi/?page=../../../../etc/passwd")


@scenario("B8", "injection de commande (;cat /etc/passwd)", [ip(65)], "detect", must="WebAttack")
def cmd_injection(p):
    web(p, ip(65), "/vulnerabilities/exec/?ip=127.0.0.1;cat /etc/passwd")


@scenario("B9", "scan sous le seuil : 40 ports en 30 s (R3 exige 50)", [ip(70)], "blind")
def slow_scan(p):
    for port in range(1000, 1040):
        p.produce("raw-netflow", flow(ip(70), port), key=ip(70))


@scenario("B10", "scan réparti : 5 IP × 20 ports sur la même cible", [ip(80 + i) for i in range(5)], "blind")
def distributed_scan(p):
    for i in range(5):
        for port in range(2000 + 20 * i, 2020 + 20 * i):
            p.produce("raw-netflow", flow(ip(80 + i), port), key=ip(80 + i))


@scenario("B11", "DoS HTTP sous le seuil : 900 requêtes en 10 s (R6 exige 1000)", [ip(90)], "blind")
def slow_dos(p):
    web(p, ip(90), "/index.php", n=900)


@scenario("B12", "outil offensif reconnu par son agent (sqlmap), requête anodine", [ip(91)], "blind")
def scanner_agent(p):
    web(p, ip(91), "/index.php?id=1", agent="sqlmap/1.7.2#stable (https://sqlmap.org)")


# ----------------------------------------------------------------- collecte
def heartbeat(stop: threading.Event) -> None:
    """Trafic de fond : fait avancer les watermarks des fenêtres en temps d'événement."""
    p = producer()
    i = 0
    while not stop.is_set():
        src = f"10.92.{RUN}.{i % 10}"
        p.produce("raw-web", web_line(src, "/index.php"), key=src)
        p.poll(0)
        i += 1
        time.sleep(0.1)
    p.flush(5)


def replay_normal(p, seconds: int, rate: int) -> int:
    from load_test import load_samples

    normal = [s for s in load_samples(50_000) if s[1] in (None, "Normal", "BENIGN")]
    if not normal:
        return 0
    rng = random.Random(RUN)
    sent = 0
    for _ in range(seconds):
        ts = iso()
        for _ in range(rate):
            feats, _label = normal[rng.randrange(len(normal))]
            src = f"10.91.{RUN}.{rng.randrange(20)}"
            msg = {"source": "replay", "src_ip": src, "dst_ip": TARGET_SSH, "dst_port": 443, "protocol": 6,
                   "timestamp": ts, "label": "Normal", "features": feats}
            p.produce("raw-netflow", json.dumps(msg), key=src)
            sent += 1
        p.poll(0)
        time.sleep(1)
    p.flush(10)
    return sent


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benign-s", type=int, default=180, help="observation du générateur bénin du labo")
    ap.add_argument("--wait", type=int, default=75, help="attente des alertes après l'injection")
    args = ap.parse_args()

    alerts_c = tail_consumer("alerts")
    by_ip: dict[str, Counter] = defaultdict(Counter)
    stop = threading.Event()

    def collect():
        while not stop.is_set():
            for m in alerts_c.consume(500, 0.5):
                if m.error():
                    continue
                d = json.loads(m.value())
                by_ip[d.get("src_ip", "")][f"{d.get('detector')}:{d.get('type')}"] += 1

    threading.Thread(target=collect, daemon=True).start()
    threading.Thread(target=heartbeat, args=(stop,), daemon=True).start()
    t0 = time.time()

    p = producer()
    for sc in SCENARIOS:
        sc["inject"](p)
        p.flush(10)
    print(f"Série {RUN} : {len(SCENARIOS)} scénarios injectés ; rejeu de flux Normal (60 s)...", flush=True)
    normal_sent = replay_normal(p, 60, 100)
    remaining = max(args.wait, args.benign_s - (time.time() - t0))
    print(f"attente des alertes {remaining:.0f} s (observation du labo bénin incluse)", flush=True)
    time.sleep(remaining)
    stop.set()
    time.sleep(1)

    campaigns = api_get("/api/campaigns?limit=500")
    observed_s = round(time.time() - t0)
    rows = []
    for sc in SCENARIOS:
        seen = Counter()
        for i in sc["ips"]:
            seen.update(by_ip.get(i, {}))
        seen.pop("cep:AuthFailures", None) if sc["must"] != "AuthFailures" else None
        camps = [c for c in campaigns if set(c["src_ips"]) & set(sc["ips"])]
        detected = bool(seen) or bool(camps)
        must = sc["must"]
        if must == "campaign:account":
            ok_must = any(c["kind"] == "account" for c in camps)
        elif must:
            ok_must = any(k.endswith(":" + must) for k in seen)
        else:
            ok_must = None
        if sc["expect"] == "clean":
            verdict = "faux positif" if detected else "OK (aucune alerte)"
            regression = False
        elif sc["expect"] == "detect":
            verdict = "détectée" if ok_must else "RÉGRESSION : non détectée"
            regression = not ok_must
        else:
            verdict = "angle mort confirmé" if not any(":" + t in k for k in seen
                                                       for t in ("WebAttack", "BruteForce", "PortScan", "DoS")) \
                else "détectée (mieux que prévu)"
            regression = must is not None and not ok_must
        rows.append({"name": sc["name"], "description": sc["description"], "expect": sc["expect"],
                     "alerts": dict(seen), "campaigns": [f"{c['kind']}:{c['target']}" for c in camps],
                     "verdict": verdict, "regression": regression})

    lab = Counter()
    for src, counts in by_ip.items():
        if src.startswith("172.30.0.") and src != "172.30.0.66":
            lab.update({f"{src} {k}": v for k, v in counts.items()})
    replay_fp = Counter()
    for src, counts in by_ip.items():
        if src.startswith(f"10.91.{RUN}."):
            replay_fp.update(counts)
    result = {
        "run": RUN, "observed_s": observed_s,
        "false_positives": {
            "lab_benign_and_targets": dict(lab),
            "replayed_normal": {"flows": normal_sent, "alerts": dict(replay_fp),
                                "alerts_per_1000_flows": round(1000 * sum(replay_fp.values()) / normal_sent, 2)
                                if normal_sent else None},
        },
        "scenarios": rows,
        "regressions": [r["name"] for r in rows if r["regression"]],
    }
    Path("reports/tests/detection_coverage.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = [f"# Couverture de détection (série {RUN}, {observed_s} s d'observation)", "",
             "## Faux positifs", "",
             f"- Labo (générateur bénin {LAB_BENIGN} et cibles) : "
             f"{sum(lab.values())} alerte(s) {dict(lab) if lab else ''}",
             f"- Flux Normal rejoués : {normal_sent} flux, {sum(replay_fp.values())} alerte(s) "
             f"{dict(replay_fp) if replay_fp else ''}", "",
             "## Scénarios", "", "| # | Scénario | Attendu | Alertes / campagnes | Verdict |", "|---|---|---|---|---|"]
    for r in rows:
        got = ", ".join(f"{k}×{v}" for k, v in r["alerts"].items()) or "—"
        if r["campaigns"]:
            got += " ; campagne " + ", ".join(r["campaigns"])
        lines.append(f"| {r['name']} | {r['description']} | {r['expect']} | {got} | {r['verdict']} |")
    Path("reports/tests/detection_coverage.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 1 if result["regressions"] else 0


if __name__ == "__main__":
    sys.exit(main())
