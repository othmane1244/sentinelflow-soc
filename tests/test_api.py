"""Tests des endpoints de l'API SOC (sans Kafka : le lifespan n'est pas lancé).

    docker run --rm -v "$PWD:/w" -w /w cyberstream/api:0.1 python -m unittest tests.test_api -v
"""
import importlib.util
import os
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "api")]

DEPS = all(importlib.util.find_spec(m) is not None for m in ("fastapi", "httpx", "aiokafka"))
# Comptes de test (P1.4), posés avant l'import de l'application
os.environ.update({"SOC_TOKEN_SECRET": "t" * 40, "SOC_ANALYST_PASSWORD": "test-analyst-pw",
                   "SOC_VIEWER_PASSWORD": "test-viewer-pw"})


def alert(alert_id, ip="203.0.113.7", type_="BruteForce", severity="high", detector="cep", offset_ms=0):
    now = int(time.time() * 1000) + offset_ms
    return {"alert_id": alert_id, "ts_ms": now, "timestamp": "2026-12-04T10:00:00.000Z", "severity": severity,
            "type": type_, "detector": detector, "src_ip": ip, "dst_ip": "172.30.0.10", "score": 1.0,
            "mitre": {"technique": "T1110", "name": "Brute Force"}, "evidence": ["e1"], "status": "new",
            "details": {"rule": "R1"}}


@unittest.skipUnless(DEPS, "fastapi / httpx / aiokafka absents")
class ApiTest(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient

        from app import main
        from app.incidents import IncidentStore

        main.store = IncidentStore()          # état propre pour chaque test
        main.state["replay_done"] = True

        class FakeProducer:                   # le journal incident-status, sans Kafka
            def __init__(self):
                self.sent = []

            async def send_and_wait(self, topic, value, key=None):
                self.sent.append((topic, key, value))

        main.producer = FakeProducer()
        from app.security import Auth

        main.auth = Auth()                    # compteurs d'échecs remis à zéro
        self.main = main
        self.client = TestClient(main.app)    # sans « with » : pas de consommateurs Kafka
        self.client.headers["Authorization"] = "Bearer " + self.login("analyste", "test-analyst-pw")

    def login(self, user, password):
        r = self.client.post("/api/auth/login", json={"username": user, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["token"]

    def test_health(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "ok")

    def test_incident_listing_and_grouping(self):
        self.main.store.ingest(alert("a1"))
        self.main.store.ingest(alert("a2", type_="AccountCompromise", severity="critical"))
        self.main.store.ingest(alert("a2"))                              # doublon ignoré
        self.main.store.ingest(alert("b1", ip="198.51.100.9", severity="low", detector="classifier"))
        data = self.client.get("/api/incidents").json()
        self.assertEqual(len(data), 2)
        top = next(i for i in data if i["src_ip"] == "203.0.113.7")
        self.assertEqual(top["count"], 2)
        self.assertEqual(top["severity"], "critical")

    def test_ip_prefix_filter(self):
        for i in range(5):
            self.main.store.ingest(alert(f"c{i}", ip=f"203.0.113.{i}", severity="critical"))
        self.main.store.ingest(alert("x1", ip="10.99.7.13", severity="low"))
        data = self.client.get("/api/incidents?limit=2&ip=10.99.").json()   # au-delà du top 2
        self.assertEqual([i["src_ip"] for i in data], ["10.99.7.13"])

    def test_patch_status(self):
        incident, _ = self.main.store.ingest(alert("a1"))
        r = self.client.patch(f"/api/incidents/{incident.id}", json={"status": "in_progress"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "in_progress")
        self.assertEqual(self.client.patch(f"/api/incidents/{incident.id}", json={"status": "bogus"}).status_code, 400)
        self.assertEqual(self.client.patch("/api/incidents/0123456789ab", json={"status": "resolved"}).status_code, 404)

    def test_status_is_journaled_before_being_applied(self):
        import json

        incident, _ = self.main.store.ingest(alert("a1"))
        self.client.patch(f"/api/incidents/{incident.id}", json={"status": "resolved", "note": "bloquée"})
        topic, key, value = self.main.producer.sent[-1]
        event = json.loads(value)
        self.assertEqual((topic, key), ("incident-status", incident.id.encode()))
        self.assertEqual((event["status"], event["note"]), ("resolved", "bloquée"))

    def test_patch_refused_while_rebuilding(self):
        incident, _ = self.main.store.ingest(alert("a1"))
        self.main.state["replay_done"] = False
        self.assertEqual(self.client.patch(f"/api/incidents/{incident.id}",
                                           json={"status": "resolved"}).status_code, 503)
        self.assertEqual(incident.status, "new")

    def test_closed_filter(self):
        incident, _ = self.main.store.ingest(alert("a1"))
        self.client.patch(f"/api/incidents/{incident.id}", json={"status": "resolved"})
        self.assertEqual(len(self.client.get("/api/incidents?closed=false").json()), 0)
        self.assertEqual(len(self.client.get("/api/incidents?closed=true").json()), 1)

    def test_failed_background_task_is_restarted_and_reported(self):
        import asyncio

        calls = []

        async def consume_alerts():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("UnsupportedCodecError: lz4")

        self.main.TASK_ERRORS.clear()
        asyncio.run(self.main.supervised(consume_alerts, retry_s=0))
        self.assertEqual(len(calls), 2)                      # relancée après l'échec
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 503)
        self.assertEqual(r.json()["status"], "degraded")
        self.assertIn("lz4", r.json()["task_errors"]["consume_alerts"])
        self.main.TASK_ERRORS.clear()
        self.assertEqual(self.client.get("/api/health").json()["status"], "ok")

    def test_stats_and_metrics(self):
        self.assertIn("latency_ms", self.client.get("/api/stats").json())
        body = self.client.get("/metrics").text
        self.assertIn("cyberstream_alerts_total", body)
        self.assertIn("cyberstream_events_per_second", body)

    def test_websocket_snapshot(self):
        self.main.store.ingest(alert("a1"))
        token = self.client.headers["Authorization"][7:]
        with self.client.websocket_connect("/ws", subprotocols=["soc.bearer", token]) as ws:
            msg = ws.receive_json()
            self.assertEqual(msg["type"], "snapshot")
            self.assertEqual(len(msg["data"]["incidents"]), 1)

    def test_open_count_is_not_capped_by_the_snapshot(self):
        """La tuile « Incidents ouverts » affichait 200 avec 627 incidents ouverts : elle comptait
        la liste du snapshot, limitée à 200. Le compte réel part maintenant avec les statistiques."""
        for n in range(205):
            self.main.store.ingest(alert(f"a{n}", ip=f"198.51.100.{n + 1}"))
        token = self.client.headers["Authorization"][7:]
        with self.client.websocket_connect("/ws", subprotocols=["soc.bearer", token]) as ws:
            data = ws.receive_json()["data"]
        self.assertEqual(len(data["incidents"]), 200)
        self.assertEqual(data["stats"]["incident_counts"], {"open": 205, "total": 205})
        self.assertEqual(self.client.get("/api/stats").json()["incident_counts"], {"open": 205, "total": 205})


@unittest.skipUnless(DEPS, "fastapi / httpx / aiokafka absents")
class SecurityTest(unittest.TestCase):
    """P1.4 : authentification, rôles, verrouillage, en-têtes, entrées."""

    def setUp(self):
        from fastapi.testclient import TestClient

        from app import main
        from app.incidents import IncidentStore
        from app.security import Auth

        main.store = IncidentStore()
        main.state["replay_done"] = True
        main.auth = Auth()
        self.main = main
        self.client = TestClient(main.app)

    def token(self, user, password):
        return self.client.post("/api/auth/login", json={"username": user, "password": password}).json()["token"]

    def test_reads_require_a_token(self):
        for path in ("/api/incidents", "/api/campaigns", "/api/stats", "/api/auth/me"):
            self.assertEqual(self.client.get(path).status_code, 401, path)
        self.assertEqual(self.client.get("/api/health").status_code, 200)   # supervision libre

    def test_forged_and_expired_tokens_are_rejected(self):
        good = self.token("lecteur", "test-viewer-pw")
        payload, sig = good.split(".")
        forged = payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB") + "." + sig
        for bad in (forged, good + "x", "abc", self.main.auth.issue("lecteur", "viewer", ttl_s=-1)["token"],
                    self.main.auth.issue("lecteur", "analyst")["token"]):     # rôle gonflé
            r = self.client.get("/api/incidents", headers={"Authorization": f"Bearer {bad}"})
            self.assertEqual(r.status_code, 401, bad)

    def test_viewer_cannot_change_status(self):
        incident, _ = self.main.store.ingest(alert("v1"))
        tok = self.token("lecteur", "test-viewer-pw")
        r = self.client.patch(f"/api/incidents/{incident.id}", json={"status": "resolved"},
                              headers={"Authorization": f"Bearer {tok}"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(incident.status, "new")

    def test_status_change_is_signed_by_the_analyst(self):
        class P:
            async def send_and_wait(self, *a, **k):
                pass
        self.main.producer = P()
        incident, _ = self.main.store.ingest(alert("v2"))
        tok = self.token("analyste", "test-analyst-pw")
        r = self.client.patch(f"/api/incidents/{incident.id}", json={"status": "in_progress"},
                              headers={"Authorization": f"Bearer {tok}"})
        self.assertEqual(r.json()["history"][-1]["by"], "analyste")

    def test_lockout_after_repeated_failures(self):
        for _ in range(5):
            r = self.client.post("/api/auth/login", json={"username": "analyste", "password": "faux"})
            self.assertEqual(r.status_code, 401)
        r = self.client.post("/api/auth/login", json={"username": "analyste", "password": "test-analyst-pw"})
        self.assertEqual(r.status_code, 429)          # même le bon mot de passe attend

    def test_unknown_user_and_disabled_account(self):
        r = self.client.post("/api/auth/login", json={"username": "root", "password": "x"})
        self.assertEqual(r.status_code, 401)
        from app.security import Auth
        self.assertEqual(Auth({"SOC_TOKEN_SECRET": "s" * 40}).users, {})    # sans mot de passe : désactivé

    def test_websocket_requires_token(self):
        from starlette.websockets import WebSocketDisconnect
        with self.assertRaises(WebSocketDisconnect):
            with self.client.websocket_connect("/ws") as ws:
                ws.receive_json()

    def test_security_headers_and_input_validation(self):
        tok = self.token("lecteur", "test-viewer-pw")
        h = {"Authorization": f"Bearer {tok}"}
        r = self.client.get("/api/incidents", headers=h)
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])
        self.assertEqual(self.client.get("/api/incidents?ip=<script>", headers=h).status_code, 422)
        self.assertEqual(self.client.get("/api/incidents?limit=100000", headers=h).status_code, 422)
        atok = self.token("analyste", "test-analyst-pw")
        r = self.client.patch("/api/incidents/../../x", json={"status": "resolved"},
                              headers={"Authorization": f"Bearer {atok}"})
        self.assertIn(r.status_code, (404, 422))
        r = self.client.patch("/api/incidents/0123456789ab", json={"status": "resolved", "note": "x" * 501},
                              headers={"Authorization": f"Bearer {atok}"})
        self.assertEqual(r.status_code, 422)

    def test_cors_only_for_declared_origins(self):
        r = self.client.options("/api/incidents", headers={"Origin": "https://evil.example",
                                                            "Access-Control-Request-Method": "GET"})
        self.assertNotEqual(r.headers.get("access-control-allow-origin"), "https://evil.example")


if __name__ == "__main__":
    unittest.main()
