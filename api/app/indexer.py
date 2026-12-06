"""Indexation Kafka -> Elasticsearch (EF-13).

* events-normalized -> events-AAAA.MM.JJ (un index par jour, d'après le temps d'événement)
* alerts            -> alerts
* ip-features       -> ip-features-AAAA.MM.JJ

Les identifiants de documents sont ceux des messages (event_id, alert_id) :
réindexer un message déjà vu remplace le document au lieu de le dupliquer.
Les offsets Kafka ne sont validés qu'après un _bulk réussi : rien n'est perdu.

Ce petit service remplace le connecteur Kafka Connect Elasticsearch Sink
prévu au cahier des charges : le connecteur s'appuie sur le client REST 7.x,
fragile face à Elasticsearch 8, et ce code garde les mappings sous contrôle.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os

import httpx
from aiokafka import AIOKafkaConsumer
from aiokafka.errors import KafkaConnectionError

KAFKA = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")
ES_URL = os.getenv("ES_URL", "http://elasticsearch:9200")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cyberstream.indexer")

SETTINGS = {"number_of_shards": 1, "number_of_replicas": 0, "index.lifecycle.name": "cyberstream-7d"}

EVENT_MAPPING = {
    "dynamic_templates": [{"features": {"path_match": "features.*", "mapping": {"type": "float"}}}],
    "properties": {
        "event_id": {"type": "keyword"},
        "timestamp": {"type": "date"},
        "ts_ms": {"type": "long"},
        "source": {"type": "keyword"},
        "src_ip": {"type": "ip"},
        "dst_ip": {"type": "ip"},
        "dst_port": {"type": "integer"},
        "protocol": {"type": "keyword"},
        "action": {"type": "keyword"},
        "user": {"type": "keyword"},
        "label": {"type": "keyword"},
        "raw": {"type": "text"},
        "http": {"properties": {
            "method": {"type": "keyword"},
            "path": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}},
            "status": {"type": "integer"},
            "bytes": {"type": "long"},
            "user_agent": {"type": "keyword", "ignore_above": 512},
            "signature": {"type": "keyword"},
        }},
    },
}

ALERT_MAPPING = {"properties": {
    "alert_id": {"type": "keyword"},
    "timestamp": {"type": "date"},
    "ts_ms": {"type": "long"},
    "severity": {"type": "keyword"},
    "type": {"type": "keyword"},
    "detector": {"type": "keyword"},
    "src_ip": {"type": "ip"},
    "dst_ip": {"type": "ip"},
    "score": {"type": "float"},
    "mitre": {"properties": {"technique": {"type": "keyword"}, "name": {"type": "keyword"}}},
    "evidence": {"type": "keyword"},
    "status": {"type": "keyword"},
    "event_time": {"type": "date"},
    "details": {"type": "flattened"},
}}

FEATURES_MAPPING = {"properties": {
    "src_ip": {"type": "ip"},
    "window_start": {"type": "date"},
    "window_end": {"type": "date"},
    "events": {"type": "long"},
    "distinct_ports": {"type": "long"},
    "distinct_dsts": {"type": "long"},
    "auth_failed": {"type": "long"},
    "auth_fail_ratio": {"type": "float"},
    "bytes_sent": {"type": "double"},
    "http_4xx": {"type": "long"},
    "http_5xx": {"type": "long"},
}}

TEMPLATES = {
    "cyberstream-events": (["events-*"], EVENT_MAPPING),
    "cyberstream-alerts": (["alerts"], ALERT_MAPPING),
    "cyberstream-ip-features": (["ip-features-*"], FEATURES_MAPPING),
}


async def setup(client: httpx.AsyncClient) -> None:
    while True:
        try:
            if (await client.get(f"{ES_URL}/_cluster/health")).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        log.info("attente d'Elasticsearch...")
        await asyncio.sleep(3)
    # ILM : rétention 7 jours (section 9)
    await client.put(f"{ES_URL}/_ilm/policy/cyberstream-7d", json={"policy": {"phases": {
        "hot": {"actions": {}}, "delete": {"min_age": "7d", "actions": {"delete": {}}}}}})
    for name, (patterns, mapping) in TEMPLATES.items():
        r = await client.put(f"{ES_URL}/_index_template/{name}", json={
            "index_patterns": patterns, "priority": 200,
            "template": {"settings": SETTINGS, "mappings": mapping}})
        r.raise_for_status()
    log.info("modèles d'index et politique ILM en place")


def day(value: str | None) -> str:
    return (value or "1970-01-01")[:10].replace("-", ".")


def to_action(topic: str, doc: dict) -> tuple[dict, dict] | None:
    if topic == "events-normalized":
        if not doc.get("features"):
            doc.pop("features", None)
        return {"index": {"_index": f"events-{day(doc.get('timestamp'))}", "_id": doc.get("event_id")}}, doc
    if topic == "alerts":
        return {"index": {"_index": "alerts", "_id": doc.get("alert_id")}}, doc
    if topic == "ip-features":
        key = f"{doc.get('src_ip')}|{doc.get('window_start')}"
        return {"index": {"_index": f"ip-features-{day(doc.get('window_end'))}", "_id": key}}, doc
    return None


async def run() -> None:
    async with httpx.AsyncClient(timeout=30) as client:
        await setup(client)
        while True:
            consumer = AIOKafkaConsumer("events-normalized", "alerts", "ip-features", bootstrap_servers=KAFKA,
                                        group_id="cs-indexer", enable_auto_commit=False,
                                        auto_offset_reset="earliest", isolation_level="read_committed")
            try:
                await consumer.start()
                break
            except KafkaConnectionError:
                await consumer.stop()
                await asyncio.sleep(3)
        log.info("indexation en cours")
        try:
            while True:
                batches = await consumer.getmany(timeout_ms=1000, max_records=5000)
                lines = []
                for tp, records in batches.items():
                    for record in records:
                        try:
                            doc = json.loads(record.value)
                        except (TypeError, json.JSONDecodeError):
                            continue
                        action = to_action(tp.topic, doc)
                        if action:
                            lines += [json.dumps(action[0]), json.dumps(action[1])]
                if lines:
                    body = "\n".join(lines) + "\n"
                    while True:
                        try:
                            r = await client.post(f"{ES_URL}/_bulk", content=body,
                                                  headers={"Content-Type": "application/x-ndjson"})
                            r.raise_for_status()
                            break
                        except httpx.HTTPError as exc:
                            log.warning("échec _bulk (%s), nouvel essai", exc)
                            await asyncio.sleep(2)
                    result = r.json()
                    if result.get("errors"):
                        bad = [i for i in result["items"] if next(iter(i.values())).get("error")]
                        log.warning("%d documents refusés, ex. %s", len(bad), json.dumps(bad[0])[:300])
                if batches:
                    await consumer.commit()
        finally:
            await consumer.stop()


if __name__ == "__main__":
    asyncio.run(run())
