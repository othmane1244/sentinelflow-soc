"""Rejeu de CIC-IDS2017 vers Kafka (EF-03) à vitesse réglable.

    python replay_producer.py --file /data/processed/replay.parquet --speed 50

Vitesse : x1 = 20 flux/s, soit le débit moyen d'origine (~2,8 M flux sur
5 journées de 8 h) ; x50 = 1 000 flux/s (test de charge T4) ; x100 = 2 000 flux/s.
Les horodatages sont réécrits à l'heure courante pour que les fenêtres en temps
d'événement de Flink se comportent comme sur du trafic réel ; l'horodatage
d'origine est conservé dans ``orig_timestamp`` et la classe dans ``label``.
"""
from __future__ import annotations

import argparse
import json
import math
import numbers
import os
import random
import signal
import sys
import time
from datetime import datetime, timezone

import pandas as pd
from confluent_kafka import Producer

from cyberstream_common.features import CANONICAL_FEATURES, protocol_name

BASE_RATE = 20.0  # flux/s à x1
TOPIC = "raw-netflow"
_running = True


def _stop(*_):
    global _running
    _running = False


def iso_now() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def synthetic_ip(label: str, rng: random.Random) -> tuple[str, str]:
    """Pour la version MachineLearningCSV (sans IP) : attaquants 172.16.0.x, victimes 192.168.10.x."""
    if label and label != "Normal":
        return f"172.16.0.{rng.randint(1, 5)}", "192.168.10.50"
    return f"192.168.10.{rng.randint(2, 60)}", f"192.168.10.{rng.randint(2, 60)}"


def build_records(df: pd.DataFrame):
    features = [c for c in CANONICAL_FEATURES if c in df.columns]
    has_ips = "src_ip" in df.columns and "dst_ip" in df.columns
    rng = random.Random(42)
    for row in df.itertuples(index=False):
        r = row._asdict()
        label = r.get("label")
        if has_ips and isinstance(r.get("src_ip"), str):
            src, dst = r["src_ip"], r["dst_ip"]
        else:
            src, dst = synthetic_ip(label, rng)
        feats = {}
        for name in features:
            value = r[name]
            if isinstance(value, numbers.Real) and math.isfinite(value):
                feats[name] = float(value)
        yield src, {
            "source": "replay",
            "src_ip": src,
            "dst_ip": dst,
            "src_port": int(r["src_port"]) if pd.notna(r.get("src_port")) else None,
            "dst_port": int(r["dst_port"]) if pd.notna(r.get("dst_port")) else None,
            "protocol": protocol_name(r.get("protocol")),
            "orig_timestamp": str(r.get("timestamp")) if r.get("timestamp") is not None else None,
            "label": label,
            "features": feats,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--file", default="/data/processed/replay.parquet")
    parser.add_argument("--speed", type=float, default=float(os.getenv("REPLAY_SPEED", "1")))
    parser.add_argument("--limit", type=int, default=0, help="nombre max de flux (0 = tout)")
    parser.add_argument("--loop", action="store_true", help="reprendre au début une fois le fichier épuisé")
    parser.add_argument("--bootstrap", default=os.getenv("KAFKA_BOOTSTRAP", "localhost:9094"))
    args = parser.parse_args()

    if not 0 < args.speed <= 1000:
        parser.error("--speed doit être compris entre 0 et 1000")
    if not os.path.exists(args.file):
        print(f"Fichier introuvable : {args.file}. Lancer d'abord ml/prepare_dataset.py.", file=sys.stderr)
        return 1

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    df = pd.read_parquet(args.file)
    rate = BASE_RATE * args.speed
    print(f"{len(df):,} flux chargés ; cible {rate:,.0f} flux/s (x{args.speed:g}) vers {TOPIC}", flush=True)

    producer = Producer({
        "bootstrap.servers": args.bootstrap,
        "linger.ms": 5,
        "compression.type": "lz4",
        "queue.buffering.max.messages": 200000,
        "acks": "1",
    })

    sent = 0
    start = time.perf_counter()
    last_report = start
    while _running:
        for key, record in build_records(df):
            if not _running or (args.limit and sent >= args.limit):
                break
            record["timestamp"] = iso_now()
            while True:
                try:
                    producer.produce(TOPIC, key=key.encode(), value=json.dumps(record, separators=(",", ":")).encode())
                    break
                except BufferError:
                    producer.poll(0.05)
            sent += 1
            producer.poll(0)
            # régulation : on ne dépasse pas le débit cible
            ahead = sent / rate - (time.perf_counter() - start)
            if ahead > 0:
                time.sleep(ahead)
            now = time.perf_counter()
            if now - last_report >= 5:
                print(f"{sent:,} flux envoyés, {sent / (now - start):,.0f} flux/s", flush=True)
                last_report = now
        if not args.loop or (args.limit and sent >= args.limit):
            break

    producer.flush(30)
    elapsed = time.perf_counter() - start
    print(f"Terminé : {sent:,} flux en {elapsed:,.1f} s ({sent / max(elapsed, 1e-9):,.0f} flux/s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
