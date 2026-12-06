"""Compte les événements normalisés UNIQUES d'une série de test de charge (préfixe 10.97.<série>.).

    docker compose --profile tests run --rm tester python tests/integration/count_series.py --run 220 --since-min 15

Sert à vérifier l'absence de perte après une panne : event_id est déterministe
(topic/partition/offset), un rejeu depuis le dernier checkpoint ne crée donc pas de doublon logique.
"""
from __future__ import annotations

import argparse
import json
import time

from confluent_kafka import Consumer, TopicPartition

from kafka_utils import KAFKA


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=int, required=True)
    ap.add_argument("--since-min", type=int, default=15)
    ap.add_argument("--expected", type=int, default=None)
    args = ap.parse_args()
    prefix = f"10.97.{args.run}.".encode()
    c = Consumer({"bootstrap.servers": KAFKA, "group.id": f"count-{time.time_ns()}", "enable.auto.commit": False})
    topic = "events-normalized"
    parts = c.list_topics(topic, timeout=10).topics[topic].partitions
    since = int((time.time() - args.since_min * 60) * 1000)
    starts = c.offsets_for_times([TopicPartition(topic, p, since) for p in parts], timeout=10)
    ends = {p: c.get_watermark_offsets(TopicPartition(topic, p), timeout=10)[1] for p in parts}
    unique, total = set(), 0
    for tp in starts:
        end = ends[tp.partition]
        if tp.offset < 0 or tp.offset >= end:
            continue
        c.assign([tp])
        while True:
            msgs = c.consume(5000, 2)
            if not msgs:
                break
            for m in msgs:
                if m.error():
                    continue
                if prefix in m.value():
                    total += 1
                    unique.add(json.loads(m.value())["event_id"])
            if msgs[-1].offset() >= end - 1:
                break
    result = {"run": args.run, "messages": total, "unique_event_ids": len(unique),
              "replayed_duplicates": total - len(unique)}
    if args.expected:
        result["expected"] = args.expected
        result["loss_pct"] = round(100 * (args.expected - len(unique)) / args.expected, 3)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
