"""Exécuteur des réponses approuvées (P2.4) : python -m app.responder

Lit le topic response-actions. Pour chaque décision signée « approve » d'un blocage d'IP :
1. contrôles : signature HMAC, action autorisée, cible non protégée, actif équipé d'un
   pare-feu (side-car iptables du labo), durée bornée ;
2. écrit la liste de blocage partagée (/blocklist/blocklist.json, écriture atomique) ;
3. attend que le pare-feu de l'actif confirme l'application (applied-<actif>.json) ;
4. publie le résultat signé : executed (avec l'échéance) ou failed (avec la raison).
Les blocages expirés ou levés (« revoke ») sont retirés, avec un résultat expired / revoked.

Au démarrage, tout le journal est relu : la liste de blocage est reconstruite à
l'identique, et seules les décisions restées sans résultat sont traitées.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from pathlib import Path

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer, TopicPartition
from aiokafka.errors import KafkaConnectionError

from .response import ALLOWED_ACTIONS, TOPIC, check_target, result_event, secret, verify

KAFKA = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")
BLOCKLIST_DIR = Path(os.getenv("BLOCKLIST_DIR", "/blocklist"))
FIREWALL_ASSETS = {a.strip() for a in os.getenv("SOC_FIREWALL_ASSETS", "172.30.0.10,172.30.0.11").split(",")
                   if a.strip()}
APPLY_TIMEOUT_S = float(os.getenv("APPLY_TIMEOUT_S", "20"))

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cyberstream.responder")


class Responder:
    def __init__(self, producer) -> None:
        self.producer = producer
        self.active: dict[str, dict] = {}      # action_id -> {ip, asset, until, decision}
        self.pending: dict[str, dict] = {}     # décisions sans résultat (relues au démarrage)
        self.version = int(time.time() * 1000)

    # -- liste de blocage ------------------------------------------------------
    def write_blocklist(self) -> int:
        self.version = max(self.version + 1, int(time.time() * 1000))
        entries = [{"ip": a["ip"], "asset": a["asset"], "until": a["until"], "action_id": aid}
                   for aid, a in self.active.items()]
        BLOCKLIST_DIR.mkdir(parents=True, exist_ok=True)
        tmp = BLOCKLIST_DIR / "blocklist.json.tmp"
        tmp.write_text(json.dumps({"version": self.version, "entries": entries}), encoding="utf-8")
        os.replace(tmp, BLOCKLIST_DIR / "blocklist.json")
        return self.version

    @staticmethod
    def applied(asset: str) -> dict:
        try:
            return json.loads((BLOCKLIST_DIR / f"applied-{asset}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    async def wait_applied(self, asset: str, ip: str, version: int, present: bool) -> bool:
        end = time.time() + APPLY_TIMEOUT_S
        while time.time() < end:
            state = self.applied(asset)
            if int(state.get("version", 0)) >= version and (ip in state.get("ips", [])) == present:
                return True
            await asyncio.sleep(0.5)
        return False

    async def publish(self, event: dict) -> None:
        await self.producer.send_and_wait(TOPIC, json.dumps(event).encode(), key=event["action_id"].encode())
        log.info("résultat %s : %s %s sur %s (%s)", event["status"], event.get("action"), event.get("target"),
                 event.get("asset"), event.get("detail"))

    # -- décisions -------------------------------------------------------------
    async def approve(self, d: dict) -> None:
        reason = None
        if d.get("action") not in ALLOWED_ACTIONS:
            reason = f"action non autorisée : {d.get('action')}"
        elif check_target(d.get("target", "")):
            reason = check_target(d.get("target", ""))
        elif d.get("asset") not in FIREWALL_ASSETS:
            reason = f"aucun pare-feu piloté pour l'actif {d.get('asset')}"
        if reason:
            await self.publish(result_event(d, "failed", reason))
            return
        until = int(time.time()) + int(d.get("ttl_s", 3600))
        self.active[d["action_id"]] = {"ip": d["target"], "asset": d["asset"], "until": until, "decision": d}
        version = self.write_blocklist()
        if await self.wait_applied(d["asset"], d["target"], version, present=True):
            await self.publish(result_event(d, "executed", f"règle DROP active sur {d['asset']}",
                                            expires_at=until * 1000))
        else:
            self.active.pop(d["action_id"], None)
            self.write_blocklist()
            await self.publish(result_event(d, "failed", f"le pare-feu de {d['asset']} n'a pas confirmé "
                                                         f"en {APPLY_TIMEOUT_S:.0f} s"))

    async def remove(self, aid: str, status: str, detail: str) -> None:
        entry = self.active.pop(aid, None)
        if entry is None:
            return
        version = self.write_blocklist()
        ok = await self.wait_applied(entry["asset"], entry["ip"], version, present=False)
        await self.publish(result_event(entry["decision"], status, detail if ok else detail + " (non confirmé)"))

    async def handle(self, event: dict, replaying: bool) -> None:
        if not verify(event):
            log.warning("événement non signé ou signature invalide ignoré : %s", event.get("action_id"))
            return
        aid, kind = event.get("action_id"), event.get("kind")
        if kind == "decision":
            if event.get("decision") == "approve":
                if replaying:
                    self.pending[aid] = event
                else:
                    await self.approve(event)
            elif event.get("decision") == "revoke":
                if replaying:
                    self.pending[aid] = event
                else:
                    await self.remove(aid, "revoked", f"blocage levé par {event.get('by')}")
        elif kind == "result":
            self.pending.pop(aid, None)
            if event.get("status") == "executed":
                d = event
                self.active[aid] = {"ip": d["target"], "asset": d["asset"],
                                    "until": int((d.get("expires_at") or 0) / 1000), "decision": d}
            elif event.get("status") in ("expired", "revoked", "failed"):
                self.active.pop(aid, None)

    async def expire(self) -> None:
        now = time.time()
        for aid in [a for a, e in self.active.items() if e["until"] <= now]:
            await self.remove(aid, "expired", "durée du blocage écoulée")


async def start(cls, **kwargs):
    while True:
        client = cls(bootstrap_servers=KAFKA, **kwargs)
        try:
            await client.start()
            return client
        except KafkaConnectionError:
            await client.stop()
            await asyncio.sleep(3)


async def run() -> None:
    if not secret():
        raise SystemExit("SOC_RESPONSE_SECRET absent (32 caractères minimum)")
    producer = await start(AIOKafkaProducer, acks="all", enable_idempotence=True)
    consumer = await start(AIOKafkaConsumer, group_id=None, enable_auto_commit=False)
    await consumer.topics()
    tps = [TopicPartition(TOPIC, p) for p in sorted(consumer.partitions_for_topic(TOPIC) or ())]
    if not tps:
        raise SystemExit(f"topic {TOPIC} absent : relancer kafka-init")
    consumer.assign(tps)
    await consumer.seek_to_beginning(*tps)
    end = await consumer.end_offsets(tps)
    responder = Responder(producer)
    replaying = True
    log.info("relecture du journal %s (%d messages)", TOPIC, sum(end.values()))
    try:
        while True:
            batches = await consumer.getmany(timeout_ms=1000, max_records=500)
            for records in batches.values():
                for msg in records:
                    try:
                        event = json.loads(msg.value)
                    except (TypeError, ValueError):
                        continue
                    await responder.handle(event, replaying)
            if replaying and all([await consumer.position(tp) >= end[tp] for tp in tps]):
                replaying = False
                responder.write_blocklist()
                log.info("journal relu : %d blocage(s) actif(s), %d décision(s) en attente",
                         len(responder.active), len(responder.pending))
                for aid, d in list(responder.pending.items()):
                    responder.pending.pop(aid, None)
                    await responder.handle(d, replaying=False)
            if not replaying:
                await responder.expire()
    finally:
        await consumer.stop()
        await producer.stop()


if __name__ == "__main__":
    asyncio.run(run())
