"""API de la console SOC : pont Kafka -> WebSocket, incidents, statistiques.

Accès (P1.4, voir security.py) : jeton « Bearer » obtenu par POST /api/auth/login.

GET   /api/health                                  libre (supervision)
POST  /api/auth/login   {"username", "password"}   libre, limité (verrouillage + nginx)
GET   /api/auth/me                                 viewer
GET   /api/incidents?limit=200&closed=true&ip=10.99.   viewer
GET   /api/campaigns                               viewer   (corrélation multi-sources)
PATCH /api/incidents/{id}  {"status", "note"}      analyst  (EF-17, journalisé dans Kafka)
GET   /api/stats                                   viewer
GET   /api/incidents/{id}/explain                  viewer   (P2.3 pourquoi, preuves, actions)
POST  /api/incidents/{id}/actions/{action_id}      analyst  (P2.4 approve | reject | revoke)
      {"decision", "note", "ttl_s"}   événement signé dans response-actions
GET   /api/assets/risk                             viewer   (P2.2 score de risque par actif)
GET   /api/threat-intel                            viewer   (P2.1 indicateurs chargés)
GET   /metrics                                     libre, port publié sur 127.0.0.1 seulement
WS    /ws   sous-protocoles « soc.bearer, <jeton> »   viewer
      messages {"type": "snapshot" | "incident" | "campaign" | "action" | "stats", "data": ...}
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from contextlib import asynccontextmanager, suppress

import httpx
from aiokafka import AIOKafkaConsumer, AIOKafkaProducer, TopicPartition
from aiokafka.errors import KafkaConnectionError, KafkaError
from fastapi import Depends, FastAPI, HTTPException, Path as PathParam, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field
from starlette.responses import Response

from . import response
from .correlation import Correlator
from .explain import auto_actions, explain_alert, explain_incident
from .incidents import STATUSES, IncidentStore
from .risk import asset_risk, load_assets
from .security import Auth
from .stats import Stats
from .threat_intel import ThreatIntel

KAFKA = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")
ES_URL = os.getenv("ES_URL", "")
LIVE_THRESHOLD_MS = 30_000  # une alerte écrite dans Kafka il y a moins de 30 s est « en direct »
STATUS_TOPIC = "incident-status"   # journal des changements de statut (rétention 30 jours)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cyberstream.api")

store = IncidentStore()
correlator = Correlator()
intel = ThreatIntel()
actions = response.ResponseStore()
stats = Stats()
# Types qui n'ouvrent pas d'incident seuls : ils n'alimentent que la corrélation (R1b)
CORRELATION_ONLY = {"AuthFailures"}
state = {"status_loaded": False, "replay_done": False, "status_events": 0, "orphans": 0,
         "unsigned_actions": 0}
producer: AIOKafkaProducer | None = None


auth = Auth()


class Hub:
    """Diffusion aux consoles connectées (client -> fin de validité de son jeton)."""

    def __init__(self) -> None:
        self.clients: dict[WebSocket, int] = {}

    def add(self, ws: WebSocket, expires_at: int) -> None:
        self.clients[ws] = expires_at

    def discard(self, ws: WebSocket) -> None:
        self.clients.pop(ws, None)

    async def send(self, message: dict) -> None:
        text = json.dumps(message, default=str)
        dead = []
        now = time.time()
        for ws, expires_at in list(self.clients.items()):
            try:
                if expires_at < now:               # session expirée : plus rien n'est envoyé
                    await ws.close(code=4401)
                    dead.append(ws)
                    continue
                await ws.send_text(text)
            except Exception:  # noqa: BLE001 - client parti
                dead.append(ws)
        for ws in dead:
            self.discard(ws)


hub = Hub()


async def start_consumer(*topics: str, **kwargs) -> AIOKafkaConsumer:
    while True:
        consumer = AIOKafkaConsumer(*topics, bootstrap_servers=KAFKA, **kwargs)
        try:
            await consumer.start()
            return consumer
        except KafkaConnectionError:
            log.warning("Kafka indisponible, nouvel essai dans 3 s")
            await consumer.stop()
            await asyncio.sleep(3)


async def assigned_consumer(topic: str, **kwargs) -> tuple[AIOKafkaConsumer, list[TopicPartition]]:
    """Consommateur sans groupe, affecté à toutes les partitions du topic, au début."""
    consumer = await start_consumer(group_id=None, enable_auto_commit=False, **kwargs)
    await consumer.topics()  # charge les métadonnées
    tps = [TopicPartition(topic, p) for p in sorted(consumer.partitions_for_topic(topic) or ())]
    if tps:
        consumer.assign(tps)
        await consumer.seek_to_beginning(*tps)
    return consumer, tps


async def caught_up(consumer: AIOKafkaConsumer, tps: list[TopicPartition], end: dict) -> bool:
    for tp in tps:
        if await consumer.position(tp) < end[tp]:
            return False
    return True


async def load_status_journal() -> None:
    """Relit tout le journal incident-status avant de rejouer les alertes."""
    consumer, tps = await assigned_consumer(STATUS_TOPIC)
    try:
        if not tps:
            raise RuntimeError(f"topic {STATUS_TOPIC} absent : relancer kafka-init")
        end = await consumer.end_offsets(tps)
        while not await caught_up(consumer, tps, end):
            for records in (await consumer.getmany(timeout_ms=1000)).values():
                for msg in records:
                    try:
                        store.load_status_event(json.loads(msg.value))
                        state["status_events"] += 1
                    except (TypeError, ValueError):
                        continue
    finally:
        await consumer.stop()
    state["status_loaded"] = True
    log.info("journal des statuts relu : %d changements", state["status_events"])


def finish_replay() -> None:
    applied, orphans = store.finish_replay()
    state["replay_done"], state["orphans"] = True, orphans
    log.info("rejeu des alertes terminé : %d incidents, statuts réappliqués en fin de rejeu %d, "
             "orphelins %d", len(store.incidents), applied, orphans)


async def consume_alerts() -> None:
    # Pas de groupe : chaque démarrage relit les alertes retenues (7 jours) pour
    # reconstruire les incidents, puis suit le flux en direct. Le journal des statuts
    # est relu d'abord, et réappliqué au fil du rejeu (voir IncidentStore).
    if not state["status_loaded"]:
        await load_status_journal()
    consumer, tps = await assigned_consumer("alerts", auto_offset_reset="earliest",
                                            isolation_level="read_committed")
    end = await consumer.end_offsets(tps) if tps else {}
    log.info("consommation du topic alerts (%d messages à rejouer)", sum(end.values()))
    try:
        while True:
            batches = await consumer.getmany(timeout_ms=500, max_records=5000)
            for records in batches.values():
                for msg in records:
                    try:
                        alert = json.loads(msg.value)
                    except (TypeError, json.JSONDecodeError):
                        continue
                    live = (time.time() * 1000 - msg.timestamp) < LIVE_THRESHOLD_MS
                    await handle_alert(alert, msg.timestamp, live)
            if not state["replay_done"] and await caught_up(consumer, tps, end):
                finish_replay()
    finally:
        await consumer.stop()


async def handle_alert(alert: dict, kafka_ts_ms: int, live: bool) -> None:
    if alert.get("type") in CORRELATION_ONLY:
        if store.is_duplicate(alert.get("alert_id")):
            return
        incident = None
    else:
        incident, _created = store.ingest(alert, kafka_ts_ms=None if state["replay_done"] else kafka_ts_ms,
                                          intel=intel.enrich(alert))
        if incident is None:
            return  # doublon
        stats.add_alert(alert, live)
    campaigns = correlator.observe(alert, incident.id if incident else "")
    for campaign in campaigns:
        for iid in campaign.incident_ids:
            if iid in store.incidents:
                store.incidents[iid].campaign_ids.add(campaign.id)
    if live:
        if incident is not None:
            await hub.send({"type": "incident", "data": incident.to_dict()})
        for campaign in campaigns:
            await hub.send({"type": "campaign", "data": campaign.to_dict()})


async def consume_responses() -> None:
    """Suit le journal response-actions (décisions des analystes, résultats du responder)."""
    consumer, tps = await assigned_consumer(response.TOPIC)
    if not tps:
        raise RuntimeError(f"topic {response.TOPIC} absent : relancer kafka-init")
    try:
        while True:
            batches = await consumer.getmany(timeout_ms=1000, max_records=1000)
            for records in batches.values():
                for msg in records:
                    try:
                        event = json.loads(msg.value)
                    except (TypeError, ValueError):
                        continue
                    if not response.verify(event):      # injecté sans le secret : ignoré
                        state["unsigned_actions"] += 1
                        continue
                    current = actions.apply(event)
                    if current and (time.time() * 1000 - msg.timestamp) < LIVE_THRESHOLD_MS:
                        await hub.send({"type": "action", "data": current})
    finally:
        await consumer.stop()


async def start_producer() -> None:
    global producer
    while True:
        candidate = AIOKafkaProducer(bootstrap_servers=KAFKA, acks="all", enable_idempotence=True)
        try:
            await candidate.start()
            producer = candidate
            return
        except KafkaConnectionError:
            await candidate.stop()
            await asyncio.sleep(3)


async def count_events() -> None:
    consumer = await start_consumer("events-normalized", group_id=None, auto_offset_reset="latest")
    try:
        while True:
            batches = await consumer.getmany(timeout_ms=500, max_records=10_000)
            stats.add_events(sum(len(records) for records in batches.values()))
    finally:
        await consumer.stop()


def stats_payload() -> dict:
    """Statistiques de la console, avec le nombre réel d'incidents : le snapshot de la
    WebSocket n'envoie que les 200 premiers, et la tuile « Incidents ouverts » plafonnait à 200."""
    return {**stats.snapshot(), "incident_counts": store.counts()}


async def push_stats() -> None:
    while True:
        await asyncio.sleep(1)
        if hub.clients:
            await hub.send({"type": "stats", "data": stats_payload()})


TASK_ERRORS: dict[str, tuple[float, str]] = {}   # tâche -> (instant, dernière erreur)
DEGRADED_FOR_S = 60


async def supervised(task_fn, retry_s: float = 5.0) -> None:
    """Relance une tâche de fond qui échoue.

    Sans cela, une exception dans le consommateur (constaté : lot Kafka compressé en lz4,
    codec absent) tuait la tâche en silence : l'API répondait « ok » mais ne recevait
    plus aucune alerte. L'erreur est journalisée et remontée par /api/health.
    """
    name = task_fn.__name__
    while True:
        try:
            await task_fn()
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - toute panne doit être vue et relancée
            TASK_ERRORS[name] = (time.time(), f"{type(exc).__name__}: {exc}"[:300])
            log.exception("tâche %s arrêtée, relance dans %.0f s", name, retry_s)
            await asyncio.sleep(retry_s)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    tasks = [asyncio.create_task(supervised(fn))
             for fn in (start_producer, consume_alerts, consume_responses, count_events, push_stats)]
    yield
    for task in tasks:
        task.cancel()
    for task in tasks:
        with suppress(asyncio.CancelledError):
            await task
    if producer is not None:
        await producer.stop()


app = FastAPI(title="CyberStream AI — API SOC", lifespan=lifespan,
              docs_url="/docs" if os.getenv("SOC_API_DOCS", "1") == "1" else None, redoc_url=None)
# La console passe par nginx (même origine) : le CORS ne sert qu'aux origines déclarées.
CORS_ORIGINS = [o.strip() for o in os.getenv("SOC_CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_methods=["GET", "POST", "PATCH"],
                   allow_headers=["Authorization", "Content-Type"], allow_credentials=False)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    if not request.url.path.startswith("/docs") and request.url.path != "/openapi.json":
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return response


def client_address(request: Request) -> str:
    # nginx (console) transmet l'adresse réelle ; en accès direct (127.0.0.1:8000), celle du socket
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "?")


def require(role: str):
    async def dependency(request: Request) -> dict:
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header[:7].lower() == "bearer " else ""
        claims = auth.verify(token) if token else None
        if claims is None:
            raise HTTPException(401, "authentification requise", headers={"WWW-Authenticate": "Bearer"})
        if not auth.allows(claims, role):
            raise HTTPException(403, f"rôle « {role} » requis")
        return claims
    return dependency


viewer = Depends(require("viewer"))
analyst = Depends(require("analyst"))
INCIDENT_ID = PathParam(pattern=r"^[0-9a-f]{12}$")


class StatusUpdate(BaseModel):
    status: str = Field(max_length=32)
    note: str = Field(default="", max_length=500)


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


@app.post("/api/auth/login")
async def login(body: Login, request: Request) -> dict:
    try:
        session = auth.login(body.username, body.password, client_address(request))
    except PermissionError as exc:
        raise HTTPException(429, str(exc)) from exc
    if session is None:
        raise HTTPException(401, "identifiants invalides")
    return session


@app.get("/api/auth/me")
async def me(claims: dict = viewer) -> dict:
    return {"user": claims["sub"], "role": claims["role"], "expires_at": claims["exp"]}


@app.get("/api/health")
async def health():
    now = time.time()
    errors = {name: msg for name, (at, msg) in TASK_ERRORS.items() if now - at < DEGRADED_FOR_S}
    body = {"status": "degraded" if errors else "ok", "incidents": len(store.incidents),
            "clients": len(hub.clients), "task_errors": errors, "replay_done": state["replay_done"],
            "status_events_replayed": state["status_events"], "status_orphans": state["orphans"],
            "response_enabled": bool(response.secret()), "unsigned_actions_ignored": state["unsigned_actions"]}
    return Response(json.dumps(body), status_code=503 if errors else 200, media_type="application/json")


@app.get("/api/campaigns")
async def campaigns(limit: int = Query(100, ge=1, le=500), _claims: dict = viewer) -> list[dict]:
    """Campagnes : une cible ou un compte attaqués depuis plusieurs IP (P1.2)."""
    return correlator.listing(limit=min(limit, 500))


@app.get("/api/incidents")
async def incidents(limit: int = Query(200, ge=1, le=1000), closed: bool = True,
                    ip: str = Query("", max_length=45, pattern=r"^[0-9A-Fa-f:.]*$"),
                    _claims: dict = viewer) -> list[dict]:
    """ip : filtre par préfixe d'IP source (« 172.30.0.66 », « 10.99. »)."""
    return store.listing(limit=min(limit, 1000), include_closed=closed, ip_prefix=ip)


@app.patch("/api/incidents/{incident_id}")
async def update_incident(body: StatusUpdate, incident_id: str = INCIDENT_ID, claims: dict = analyst) -> dict:
    if body.status not in STATUSES:
        raise HTTPException(400, f"statut attendu parmi {STATUSES}")
    if not state["replay_done"]:
        raise HTTPException(503, "reconstruction des incidents en cours, réessayer")
    current = store.incidents.get(incident_id)
    if current is None:
        raise HTTPException(404, "incident inconnu")
    event = {"incident_id": incident_id, "status": body.status, "by": claims["sub"],
             "at_ms": int(time.time() * 1000),
             "note": body.note[:500], "src_ip": current.src_ip, "first_seen_ms": current.first_seen_ms}
    # Écrit (acks=all) AVANT d'être appliqué : un statut affiché est un statut durable.
    if producer is None:
        raise HTTPException(503, "Kafka indisponible : statut non enregistré")
    try:
        await producer.send_and_wait(STATUS_TOPIC, json.dumps(event).encode(), key=incident_id.encode())
    except KafkaError as exc:
        raise HTTPException(503, f"Kafka indisponible : statut non enregistré ({exc})") from exc
    incident = store.set_status(incident_id, body.status, by=event["by"], at_ms=event["at_ms"], note=event["note"])
    await hub.send({"type": "incident", "data": incident.to_dict()})
    asyncio.create_task(persist_status(incident.src_ip, incident.first_seen_ms, incident.last_seen_ms, body.status))
    return incident.to_dict()


async def persist_status(src_ip: str, first_ms: int, last_ms: int, status: str) -> None:
    """Reporte le statut sur les alertes indexées dans Elasticsearch (si le profil storage tourne)."""
    if not ES_URL:
        return
    query = {
        "script": {"source": "ctx._source.status = params.s", "params": {"s": status}},
        # par IP et plage de temps de l'incident (plus de liste d'identifiants en mémoire)
        "query": {"bool": {"filter": [{"term": {"src_ip": src_ip}},
                                      {"range": {"ts_ms": {"gte": first_ms, "lte": last_ms}}}]}},
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            await client.post(f"{ES_URL}/alerts/_update_by_query?conflicts=proceed", json=query)
    except httpx.HTTPError as exc:
        log.warning("statut non reporté dans Elasticsearch : %s", exc)


ACTION_ID = PathParam(pattern=r"^[0-9a-f]{12}$")


class ActionDecision(BaseModel):
    decision: str = Field(pattern=r"^(approve|reject|revoke)$")
    note: str = Field(default="", max_length=500)
    ttl_s: int = Field(default=response.DEFAULT_TTL_S, ge=60, le=response.MAX_TTL_S)


# Transitions autorisées : état courant de l'action -> décisions possibles
TRANSITIONS = {
    "proposed": {"approve", "reject"},
    "rejected": {"approve"},
    "failed": {"approve"},
    "expired": {"approve"},
    "revoked": {"approve"},
    "executed": {"revoke"},
}


def incident_actions(incident_id: str) -> tuple[dict, list[dict]]:
    current = store.incidents.get(incident_id)
    if current is None:
        raise HTTPException(404, "incident inconnu")
    data = current.to_dict()
    return data, actions.for_incident(incident_id, auto_actions(data))


@app.get("/api/incidents/{incident_id}/explain")
async def explain(incident_id: str = INCIDENT_ID, _claims: dict = viewer) -> dict:
    """Pourquoi l'incident existe, sur quelles preuves, et quoi faire (P2.3)."""
    data, proposals = incident_actions(incident_id)
    return {"incident": incident_id, **explain_incident(data),
            "alerts": [{"alert_id": a.get("alert_id"), "type": a.get("type"), "detector": a.get("detector"),
                        "severity": a.get("severity"), **explain_alert({**a, "src_ip": data["src_ip"]})}
                       for a in data["alerts"][:10]],
            "actions": proposals, "response_enabled": bool(response.secret())}


@app.post("/api/incidents/{incident_id}/actions/{action_id}")
async def decide_action(body: ActionDecision, incident_id: str = INCIDENT_ID, action_id: str = ACTION_ID,
                        claims: dict = analyst) -> dict:
    """Décision d'un analyste sur une action proposée (P2.4). Rien ne s'exécute sans elle."""
    if not response.secret():
        raise HTTPException(503, "réponse désactivée : SOC_RESPONSE_SECRET absent")
    _data, proposals = incident_actions(incident_id)
    proposal = next((p for p in proposals if p["action_id"] == action_id), None)
    if proposal is None:
        raise HTTPException(404, "action non proposée pour cet incident")
    if proposal["refused_reason"]:
        raise HTTPException(409, f"action impossible : {proposal['refused_reason']}")
    allowed = TRANSITIONS.get(proposal["status"], set())
    if body.decision not in allowed:
        raise HTTPException(409, f"décision « {body.decision} » impossible à l'état « {proposal['status']} »")
    event = response.decision_event(incident_id, proposal, body.decision, by=claims["sub"],
                                    note=body.note, ttl_s=body.ttl_s)
    if producer is None:
        raise HTTPException(503, "Kafka indisponible : décision non enregistrée")
    try:
        await producer.send_and_wait(response.TOPIC, json.dumps(event).encode(), key=action_id.encode())
    except KafkaError as exc:
        raise HTTPException(503, f"Kafka indisponible : décision non enregistrée ({exc})") from exc
    current = actions.apply(event)
    await hub.send({"type": "action", "data": current})
    return current


@app.get("/api/assets/risk")
async def assets_risk(_claims: dict = viewer) -> list[dict]:
    """Score de risque par actif (P2.2), recalculé à chaque appel."""
    return asset_risk([i.to_dict() for i in store.incidents.values()], load_assets())


@app.get("/api/threat-intel")
async def threat_intel_status(_claims: dict = viewer) -> dict:
    intel.maybe_reload()
    return {"ips": len(intel.ips), "networks": len(intel.networks), "domains": len(intel.domains),
            "files": sorted(os.path.basename(path) for path in intel._mtimes)}


@app.get("/api/stats")
async def get_stats(_claims: dict = viewer) -> dict:
    return stats_payload()


@app.get("/metrics")
async def metrics() -> Response:
    stats.snapshot()  # rafraîchit la jauge du débit
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.websocket("/ws")
async def websocket(ws: WebSocket) -> None:
    # Le navigateur ne peut pas poser d'en-tête Authorization sur une WebSocket. Le jeton
    # passe en sous-protocole (« soc.bearer, <jeton> ») plutôt que dans l'URL : il
    # n'apparaît ainsi ni dans les journaux d'accès ni dans l'historique.
    offered = [p.strip() for p in ws.headers.get("sec-websocket-protocol", "").split(",")]
    token = offered[1] if len(offered) >= 2 and offered[0] == "soc.bearer" else ""
    claims = auth.verify(token) if token else None
    if claims is None:
        await ws.close(code=4401)
        return
    await ws.accept(subprotocol="soc.bearer")
    hub.add(ws, claims["exp"])
    try:
        await ws.send_text(json.dumps({"type": "snapshot", "data": {
            "incidents": store.listing(), "campaigns": correlator.listing(),
            "stats": stats_payload()}}, default=str))
        while True:
            await ws.receive_text()  # la console n'envoie rien ; on détecte la déconnexion
    except WebSocketDisconnect:
        pass
    finally:
        hub.discard(ws)
