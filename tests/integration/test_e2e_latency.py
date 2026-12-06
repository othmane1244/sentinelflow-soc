"""P1.5 — latence de bout en bout (log brut -> console) et comportement sous charge.

Mesure ce que voit l'analyste : du moment où une ligne de journal entre dans Kafka
(raw-web) jusqu'à la réception de l'incident par une console connectée en WebSocket
(normalisation, job CEP R5, topic alerts, API, diffusion). Le chemin traverse donc
toute la chaîne, authentification de la WebSocket comprise.

Paliers de charge de fond (requêtes web bénignes réparties sur 250 IP, sous le seuil
R6) ; à chaque palier, une sonde SQLi toutes les PROBE_EVERY_S secondes depuis une IP
neuve. Résultat : p50 / p95 / max par palier, sondes perdues, débit réellement tenu.

    docker compose run --rm -T --no-deps -v "$PWD:/w" -w /w -e PYTHONPATH=/w/api \
        --entrypoint python api tests/integration/test_e2e_latency.py

(image api : aiokafka + websockets ; identifiants pris dans l'environnement du service)
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import statistics
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import websockets
from aiokafka import AIOKafkaProducer

KAFKA = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")
API = os.getenv("API_URL", "http://api:8000")
RUN = random.randint(1, 250)
PROBE_EVERY_S = 2.0
SQLI = "/vulnerabilities/sqli/?id=1'+UNION+SELECT+user,password+FROM+users--&Submit=Submit"


def web_line(ip: str, path: str) -> bytes:
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%d/%b/%Y:%H:%M:%S +0000")
    iso = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
    line = f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
    return json.dumps({"@timestamp": iso, "message": line,
                       "fields": {"topic": "raw-web", "dst_ip": "172.30.0.11", "dst_port": 80}}).encode()


def login() -> str:
    req = urllib.request.Request(API + "/api/auth/login", method="POST", headers={"Content-Type": "application/json"},
                                 data=json.dumps({"username": os.getenv("SOC_ANALYST_USER", "analyste"),
                                                  "password": os.environ["SOC_ANALYST_PASSWORD"]}).encode())
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())["token"]


def pct(values: list[float], p: float):
    if not values:
        return None
    s = sorted(values)
    return round(s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))], 3)


async def background_load(producer, rate: int, stop: asyncio.Event, counter: dict) -> None:
    """Requêtes bénignes à `rate` lignes/s (par lots de 10 ms)."""
    if rate <= 0:
        return
    pages = ["/", "/index.php", "/login.php", "/about", "/img/logo.png", "/css/site.css"]
    start, sent = time.perf_counter(), 0
    while not stop.is_set():
        due = int((time.perf_counter() - start) * rate)
        for _ in range(min(due - sent, 2000)):
            ip = f"10.95.{sent % 250}.{(sent // 250) % 250 + 1}"
            await producer.send("raw-web", web_line(ip, random.choice(pages)), key=ip.encode())
            sent += 1
        counter["sent"] = sent
        await asyncio.sleep(0.01)


async def phase(ws_queue: asyncio.Queue, producer, rate: int, seconds: int, index: int) -> dict:
    stop, counter = asyncio.Event(), {"sent": 0}
    load = asyncio.create_task(background_load(producer, rate, stop, counter))
    await asyncio.sleep(3)                                  # la charge s'installe
    sent_at: dict[str, float] = {}
    latencies: dict[str, float] = {}
    t0 = time.perf_counter()
    k = 0
    while time.perf_counter() - t0 < seconds:
        k += 1
        ip = f"10.96.{RUN}.{index * 60 + k}"
        await producer.send_and_wait("raw-web", web_line(ip, SQLI), key=ip.encode())
        sent_at[ip] = time.perf_counter()
        deadline = time.perf_counter() + PROBE_EVERY_S
        while time.perf_counter() < deadline:
            try:
                msg = await asyncio.wait_for(ws_queue.get(), timeout=max(0.01, deadline - time.perf_counter()))
            except asyncio.TimeoutError:
                break
            src = msg.get("src_ip")
            if src in sent_at and src not in latencies:
                latencies[src] = msg["_rx"] - sent_at[src]
    # dernières sondes : 20 s de grâce
    grace = time.perf_counter() + 20
    while len(latencies) < len(sent_at) and time.perf_counter() < grace:
        try:
            msg = await asyncio.wait_for(ws_queue.get(), timeout=1)
        except asyncio.TimeoutError:
            continue
        src = msg.get("src_ip")
        if src in sent_at and src not in latencies:
            latencies[src] = msg["_rx"] - sent_at[src]
    stop.set()
    await load
    elapsed = time.perf_counter() - t0 + 3
    values = list(latencies.values())
    return {"background_rate_target": rate, "background_rate_sent": round(counter["sent"] / elapsed, 1),
            "probes": len(sent_at), "received": len(values), "lost": len(sent_at) - len(values),
            "p50_s": pct(values, 50), "p95_s": pct(values, 95), "max_s": round(max(values), 3) if values else None,
            "mean_s": round(statistics.mean(values), 3) if values else None}


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rates", default="0,500,2000", help="paliers de charge de fond (lignes/s)")
    ap.add_argument("--seconds", type=int, default=40)
    ap.add_argument("--out", default="reports/tests/e2e_latency")
    args = ap.parse_args()
    token = login()
    producer = AIOKafkaProducer(bootstrap_servers=KAFKA, acks="all", enable_idempotence=True, linger_ms=5)
    await producer.start()
    queue: asyncio.Queue = asyncio.Queue()
    ws_url = API.replace("http", "ws", 1) + "/ws"
    results = []
    try:
        async with websockets.connect(ws_url, subprotocols=["soc.bearer", token], max_size=None) as ws:
            async def reader():
                async for raw in ws:
                    rx = time.perf_counter()
                    msg = json.loads(raw)
                    if msg.get("type") == "incident" and str(msg["data"].get("src_ip", "")).startswith("10.96."):
                        await queue.put({**msg["data"], "_rx": rx})
            task = asyncio.create_task(reader())
            for i, rate in enumerate(int(r) for r in args.rates.split(",")):
                res = await phase(queue, producer, rate, args.seconds, i)
                results.append(res)
                print(json.dumps(res), flush=True)
                await asyncio.sleep(10)                     # vidange entre paliers
            task.cancel()
    finally:
        await producer.stop()
    report = {"run": RUN, "path": "raw-web -> normalize -> CEP R5 -> alerts -> API -> WebSocket",
              "probe_every_s": PROBE_EVERY_S, "phases": results,
              "objective": "latence < 5 s (cahier des charges)",
              "ok": all(r["lost"] == 0 and (r["p95_s"] or 99) < 5 for r in results)}
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    lines = ["# Latence de bout en bout (P1.5)", "", f"Chemin : {report['path']}.", "",
             "| Charge de fond visée | tenue | Sondes | Reçues | p50 | p95 | max |", "|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['background_rate_target']}/s | {r['background_rate_sent']}/s | {r['probes']} | "
                     f"{r['received']} | {r['p50_s']} s | {r['p95_s']} s | {r['max_s']} s |")
    lines += ["", f"Objectif < 5 s, sans perte : **{'atteint' if report['ok'] else 'NON atteint'}**."]
    out.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
