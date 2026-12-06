"""Test de charge : injecte des flux réseau à débit constant et mesure le pipeline de bout en bout.

    docker compose --profile tests run --rm tester python tests/integration/load_test.py --rate 1000 --duration 60

* Producteur cadencé par tranches de 100 ms sur raw-netflow (horodatage = instant d'envoi).
  Les features viennent de data/processed/replay.parquet (vrais flux, donc de vraies alertes ML)
  ou, à défaut, sont synthétiques.
* Consommateur sur events-normalized et alerts, filtré sur les IP du test (10.97.<run>.x) :
  latence = instant de réception - ts_ms de l'événement.
* Pertes : nombre d'event_id DISTINCTS reçus / nombre de messages produits
  (event_id est déterministe : un rejeu après panne ne crée pas de doublon logique).
Résultat : reports/tests/load_<label>.json
"""
from __future__ import annotations

import argparse
import json
import os
import random
import threading
import time
from collections import defaultdict
from pathlib import Path

from kafka_utils import iso, percentile, producer, tail_consumer

PARQUET = Path("data/processed/replay.parquet")


def load_samples(limit: int = 20000) -> list[tuple[dict, str]]:
    if not PARQUET.exists():
        return []
    import pandas as pd

    from cyberstream_common.features import CANONICAL_FEATURES

    df = pd.read_parquet(PARQUET)
    df = df.sample(min(limit, len(df)), random_state=7)
    cols = [c for c in CANONICAL_FEATURES if c in df.columns]
    out = []
    for row in df[cols + (["label"] if "label" in df.columns else [])].to_dict("records"):
        feats = {k: float(row[k]) for k in cols if row[k] == row[k]}
        out.append((feats, str(row.get("label", "Normal"))))
    return out


def es_count(prefix: str, expected: int, timeout: float = 120) -> dict:
    """Documents indexés dans Elasticsearch pour les IP du test. _id = event_id :
    un événement rejoué après une panne écrase sa copie au lieu de s'ajouter."""
    import urllib.request

    url = os.getenv("ES_URL", "http://elasticsearch:9200") + "/events-*/_count"
    body = json.dumps({"query": {"term": {"src_ip": prefix + "0/24"}}}).encode()
    count, last, stable_since, end = None, None, time.time(), time.time() + timeout
    while time.time() < end:
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                count = json.loads(r.read())["count"]
        except Exception as exc:  # noqa: BLE001 - Elasticsearch absent (profil storage)
            return {"error": str(exc)}
        if count >= expected:
            break
        if count != last:
            last, stable_since = count, time.time()
        elif time.time() - stable_since > 20:
            break
        time.sleep(2)
    return {"count": count, "expected_unique": expected, "duplicates_in_es": max(0, count - expected)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rate", type=int, default=1000, help="messages / s")
    ap.add_argument("--duration", type=int, default=60, help="durée d'injection (s)")
    ap.add_argument("--drain", type=int, default=60, help="attente max après injection (s)")
    ap.add_argument("--label", default=None)
    ap.add_argument("--ips", type=int, default=250, help="nombre d'IP sources distinctes")
    ap.add_argument("--es", action="store_true", help="compter aussi les documents indexés dans Elasticsearch")
    args = ap.parse_args()
    label = args.label or f"{args.rate}eps"
    run = random.randint(1, 250)
    prefix = f"10.97.{run}."
    samples = load_samples() or [({"flow_duration": 120.0, "tot_fwd_pkts": 3.0, "tot_bwd_pkts": 2.0,
                                   "flow_pkts_s": 40.0}, "Normal")]
    print(f"[{label}] série {run}, {args.rate} msg/s pendant {args.duration} s, "
          f"{len(samples)} flux modèles ({'replay.parquet' if len(samples) > 1 else 'synthétiques'})")

    events_c = tail_consumer("events-normalized")
    alerts_c = tail_consumer("alerts")
    stop = threading.Event()
    t0 = time.time()
    seen_events: set[str] = set()
    dup_events = 0
    ev_lat: list[float] = []
    al_lat: list[float] = []
    alert_types: dict[str, int] = defaultdict(int)
    # alertes ML distinctes par (IP, type, détecteur, gravité, minute) : 1 attendu après dédoublonnage
    ml_keys: dict[tuple, set] = defaultdict(set)
    # Ordre par IP : la clé Kafka est l'IP, ses événements doivent sortir dans l'ordre
    # d'émission (horodatages croissants) et toujours de la même partition.
    last_ts: dict[str, int] = {}
    partitions_by_ip: dict[str, set] = defaultdict(set)
    order_violations = 0
    dup_alerts = 0
    seen_alerts: set[str] = set()
    per_sec_in: dict[int, int] = defaultdict(int)
    per_sec_out: dict[int, int] = defaultdict(int)
    lock = threading.Lock()

    def consume() -> None:
        nonlocal dup_events, order_violations, dup_alerts
        while not stop.is_set():
            for c in (events_c, alerts_c):
                msgs = c.consume(2000, 0.05)
                now = time.time()
                for m in msgs:
                    if m.error():
                        continue
                    raw = m.value()
                    if prefix.encode() not in raw:
                        continue
                    d = json.loads(raw)
                    if not str(d.get("src_ip", "")).startswith(prefix):
                        continue
                    lat = now - d["ts_ms"] / 1000
                    with lock:
                        if m.topic() == "events-normalized":
                            if d["event_id"] in seen_events:
                                dup_events += 1
                                continue
                            seen_events.add(d["event_id"])
                            ip = d["src_ip"]
                            partitions_by_ip[ip].add(m.partition())
                            if d["ts_ms"] < last_ts.get(ip, 0):
                                order_violations += 1
                            last_ts[ip] = max(last_ts.get(ip, 0), d["ts_ms"])
                            ev_lat.append(lat)
                            per_sec_out[int(now - t0)] += 1
                        else:
                            if d["alert_id"] in seen_alerts:
                                dup_alerts += 1
                                continue
                            seen_alerts.add(d["alert_id"])
                            al_lat.append(lat)
                            alert_types[f"{d['detector']}:{d['type']}"] += 1
                            if d["detector"] != "cep":
                                ml_keys[(d["src_ip"], d["type"], d["detector"], d["severity"],
                                         d["ts_ms"] // 60000)].add(d["alert_id"])

    th = threading.Thread(target=consume, daemon=True)
    th.start()

    p = producer()
    produced = 0
    errors = 0

    def on_delivery(err, _msg):
        nonlocal errors
        if err is not None:
            errors += 1

    tick = 0.1
    per_tick = args.rate * tick
    budget = 0.0
    next_t = time.time()
    end = t0 + args.duration
    rng = random.Random(run)
    while time.time() < end:
        budget += per_tick
        n = int(budget)
        budget -= n
        ts = iso()
        for _ in range(n):
            feats, lab = samples[rng.randrange(len(samples))]
            ip = f"{prefix}{rng.randrange(args.ips)}"
            msg = {"source": "replay", "src_ip": ip, "dst_ip": "172.30.0.10", "dst_port": rng.choice((22, 80, 443)),
                   "protocol": 6, "timestamp": ts, "label": lab, "features": feats}
            while True:
                try:
                    p.produce("raw-netflow", json.dumps(msg, separators=(",", ":")), key=ip, on_delivery=on_delivery)
                    break
                except BufferError:
                    p.poll(0.05)
            produced += 1
        per_sec_in[int(time.time() - t0)] += n
        p.poll(0)
        next_t += tick
        sleep = next_t - time.time()
        if sleep > 0:
            time.sleep(sleep)
    p.flush(30)
    inject_s = time.time() - t0
    print(f"[{label}] injection terminée : {produced} messages en {inject_s:.1f} s "
          f"({produced / inject_s:.0f} msg/s), erreurs producteur : {errors}")

    drain_deadline = time.time() + args.drain
    last_count, stable_since = -1, time.time()
    while time.time() < drain_deadline:
        with lock:
            count = len(seen_events)
        if count >= produced:
            break
        if count != last_count:
            last_count, stable_since = count, time.time()
        elif time.time() - stable_since > 20:
            break  # plus rien n'arrive depuis 20 s
        time.sleep(0.5)
    drained_at = time.time() - t0
    time.sleep(3)  # dernières alertes
    stop.set()
    th.join(5)
    es_events = es_count(prefix, len(seen_events)) if args.es else None

    with lock:
        received = len(seen_events)
        timeline = [{"t": s, "in": per_sec_in.get(s, 0), "out": per_sec_out.get(s, 0)}
                    for s in range(int(max(list(per_sec_out) + list(per_sec_in) + [0])) + 1)]
        backlog, peak_backlog = 0, 0
        for row in timeline:
            backlog += row["in"] - row["out"]
            row["backlog"] = backlog
            peak_backlog = max(peak_backlog, backlog)
        steady = [r["out"] for r in timeline[5:int(inject_s)]] or [0]
        result = {
            "label": label, "run": run, "target_rate": args.rate, "duration_s": args.duration,
            "produced": produced, "producer_errors": errors,
            "achieved_input_rate": round(produced / inject_s, 1),
            "normalized_unique": received, "duplicates": dup_events,
            "duplicate_alerts_in_kafka": dup_alerts,
            "order_violations_per_ip": order_violations,
            "ips_on_several_partitions": sum(1 for v in partitions_by_ip.values() if len(v) > 1),
            "es_events_indexed": es_events,
            "loss_pct": round(100 * (produced - received) / produced, 3) if produced else None,
            "output_rate_avg_steady": round(sum(steady) / len(steady), 1),
            "output_rate_max": max(r["out"] for r in timeline) if timeline else 0,
            "peak_backlog_msgs": peak_backlog,
            "drained_at_s": round(drained_at, 1),
            "drain_after_injection_s": round(drained_at - inject_s, 1),
            "event_latency_s": {k: round(v, 3) if v is not None else None for k, v in {
                "p50": percentile(ev_lat, 50), "p95": percentile(ev_lat, 95),
                "p99": percentile(ev_lat, 99), "max": max(ev_lat, default=None)}.items()},
            "alerts": sum(alert_types.values()),
            "alert_latency_s": {k: round(v, 3) if v is not None else None for k, v in {
                "p50": percentile(al_lat, 50), "p95": percentile(al_lat, 95),
                "p99": percentile(al_lat, 99), "max": max(al_lat, default=None)}.items()},
            "alert_types": dict(sorted(alert_types.items(), key=lambda kv: -kv[1])[:10]),
            "ml_alerts_unique": sum(len(v) for v in ml_keys.values()),
            "ml_alert_keys": len(ml_keys),
            "ml_alerts_max_per_key": max((len(v) for v in ml_keys.values()), default=0),
            "alerts_per_1000_events": round(1000 * sum(alert_types.values()) / received, 2) if received else None,
            "timeline": timeline,
        }
    out = Path(f"reports/tests/load_{label}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    short = {k: v for k, v in result.items() if k != "timeline"}
    print(json.dumps(short, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
