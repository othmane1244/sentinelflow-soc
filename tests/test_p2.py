"""Tests P2 : threat intelligence, risque par actif, explication, réponse semi-automatique.

    docker run --rm -v "$PWD:/w" -w /w cyberstream/api:0.1 python -m unittest tests.test_p2 -v
"""
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "api")]

os.environ.update({"SOC_TOKEN_SECRET": "t" * 40, "SOC_ANALYST_PASSWORD": "test-analyst-pw",
                   "SOC_VIEWER_PASSWORD": "test-viewer-pw", "SOC_RESPONSE_SECRET": "r" * 40})
DEPS = all(importlib.util.find_spec(m) is not None for m in ("fastapi", "httpx", "aiokafka"))

FEED = """# commentaire
203.0.113.0/24,cidr,demo,scanner,medium
203.0.113.128/25,cidr,demo2,c2,high
198.51.100.23,ip,demo,botnet,high
evil.example,domain,demo,phishing,high
pas-une-ip,ip,demo,x,high
"""


def alert(alert_id, ip="203.0.113.7", type_="BruteForce", severity="high", detector="cep", dst="172.30.0.10",
          details=None):
    return {"alert_id": alert_id, "ts_ms": int(time.time() * 1000), "timestamp": "2026-12-05T10:00:00.000Z",
            "severity": severity, "type": type_, "detector": detector, "src_ip": ip, "dst_ip": dst,
            "score": 1.0, "mitre": {}, "evidence": ["ev1"], "details": details or {"rule": "R1", "failures": 25}}


class ThreatIntelTest(unittest.TestCase):
    def setUp(self):
        from app.threat_intel import ThreatIntel
        self.dir = tempfile.TemporaryDirectory()
        Path(self.dir.name, "feed.csv").write_text(FEED, encoding="utf-8")
        self.ti = ThreatIntel(self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    def test_ip_exact_and_most_specific_cidr(self):
        self.assertEqual(self.ti.lookup_ip("198.51.100.23")["category"], "botnet")
        self.assertEqual(self.ti.lookup_ip("203.0.113.7")["source"], "demo")
        self.assertEqual(self.ti.lookup_ip("203.0.113.200")["source"], "demo2")   # /25 plus spécifique
        self.assertIsNone(self.ti.lookup_ip("10.0.0.1"))
        self.assertIsNone(self.ti.lookup_ip("pas-une-ip"))

    def test_domain_in_http_path_including_subdomains(self):
        hit = self.ti.enrich(alert("a", ip="10.0.0.1", details={"path": "/?page=http://cdn.evil.example/x.php"}))
        self.assertIsNone(hit["ip"])
        self.assertEqual(hit["domains"][0]["matched"], "cdn.evil.example")
        self.assertIsNone(self.ti.enrich(alert("b", ip="10.0.0.1", details={"path": "/?q=evil.example"})))

    def test_hot_reload_when_file_changes(self):
        path = Path(self.dir.name, "feed2.csv")
        path.write_text("10.9.9.9,ip,new,scanner,low\n", encoding="utf-8")
        self.ti.reload()
        self.assertEqual(self.ti.lookup_ip("10.9.9.9")["confidence"], "low")


class IncidentIntelTest(unittest.TestCase):
    def test_high_confidence_bumps_severity_once(self):
        from app.incidents import IncidentStore
        store = IncidentStore()
        hit = {"ip": {"indicator": "198.51.100.23", "source": "demo", "category": "botnet", "confidence": "high"},
               "domains": []}
        inc, _ = store.ingest(alert("a1", ip="198.51.100.23", severity="medium"), intel=hit)
        self.assertEqual(inc.severity, "high")
        inc, _ = store.ingest(alert("a2", ip="198.51.100.23", severity="medium"), intel=hit)
        self.assertEqual(inc.severity, "high")                # pas de double relèvement
        self.assertEqual(inc.to_dict()["threat_intel"]["ip"]["category"], "botnet")

    def test_medium_confidence_is_shown_but_does_not_bump(self):
        from app.incidents import IncidentStore
        hit = {"ip": {"indicator": "203.0.113.0/24", "source": "d", "category": "scanner", "confidence": "medium"}}
        inc, _ = IncidentStore().ingest(alert("a1", severity="medium"), intel=hit)
        self.assertEqual(inc.severity, "medium")
        self.assertIsNotNone(inc.threat_intel)


class RiskTest(unittest.TestCase):
    def test_score_weights_criticality_decay_and_closed(self):
        from app.risk import asset_risk
        now = 1_000_000_000_000
        incs = [
            {"id": "a", "src_ip": "1.1.1.1", "type": "WebAttack", "severity": "critical", "status": "new",
             "last_seen_ms": now, "dst_ips": ["172.30.0.11"]},
            {"id": "b", "src_ip": "2.2.2.2", "type": "BruteForce", "severity": "high", "status": "resolved",
             "last_seen_ms": now, "dst_ips": ["172.30.0.10"]},
            {"id": "c", "src_ip": "3.3.3.3", "type": "BruteForce", "severity": "high", "status": "new",
             "last_seen_ms": now - 30 * 60_000, "dst_ips": ["172.30.0.10"]},       # une demi-vie
        ]
        assets = {"172.30.0.11": {"ip": "172.30.0.11", "name": "dvwa", "criticality": 5},
                  "172.30.0.10": {"ip": "172.30.0.10", "name": "ssh", "criticality": 4}}
        rows = {r["ip"]: r for r in asset_risk(incs, assets, now_ms=now)}
        self.assertEqual(rows["172.30.0.11"]["score"], 50.0)          # 5/5 × 50
        self.assertEqual(rows["172.30.0.10"]["score"], 12.0)          # 4/5 × 30 × 0,5 ; résolu ignoré
        self.assertEqual(rows["172.30.0.10"]["open_incidents"], 1)
        self.assertEqual(rows["172.30.0.11"]["level"], "élevé")

    def test_factors_and_cap(self):
        from app.risk import asset_risk
        now = 1_000_000_000_000
        inc = {"id": "a", "src_ip": "1.1.1.1", "type": "X", "severity": "critical", "status": "new",
               "last_seen_ms": now, "dst_ips": ["9.9.9.9"], "progression": True, "campaigns": ["c"],
               "threat_intel": {"ip": {"confidence": "high"}}}
        row = asset_risk([inc, {**inc, "id": "b"}], {}, now_ms=now)[0]
        self.assertEqual(row["score"], 100.0)                         # plafonné
        self.assertEqual(row["criticality"], 2)                       # actif hors inventaire


class ExplainTest(unittest.TestCase):
    def test_rule_explanations_cite_threshold_and_evidence(self):
        from app.explain import explain_alert
        e = explain_alert(alert("a", details={"rule": "R1", "failures": 25, "user": "root"}))
        self.assertIn("25 échecs", e["why"])
        self.assertIn("seuil R1 : 20", e["why"])
        self.assertIn("compte visé : root", e["evidence"])
        self.assertTrue(any("Bloquer l'IP source 203.0.113.7" in r for r in e["recommended"]))
        e = explain_alert(alert("b", type_="WebAttack",
                                details={"rule": "R5", "signature": "SQLi", "path": "/?id=1' OR 1=1"}))
        self.assertIn("SQLi", e["why"])

    def test_ml_explanation(self):
        from app.explain import explain_alert
        e = explain_alert(alert("m", type_="DoS", detector="classifier+autoencoder",
                                details={"class": "DoS", "probability": 0.97, "ae_error": 0.31, "dst_port": 80}))
        self.assertIn("classifieur", e["why"])
        self.assertIn("autoencodeur", e["why"])

    def test_incident_summary_and_auto_actions(self):
        from app.explain import auto_actions, explain_incident
        inc = {"src_ip": "203.0.113.7", "count": 3, "types": {"PortScan": 1, "WebAttack": 2},
               "dst_ips": ["172.30.0.11"], "alerts": [alert("a", type_="WebAttack", details={"rule": "R5"})],
               "progression": True, "kill_chain": ["Reconnaissance", "Initial Access"],
               "threat_intel": {"ip": {"source": "demo", "category": "scanner", "confidence": "medium"}}}
        e = explain_incident(inc)
        self.assertIn("Reconnaissance → Initial Access", e["summary"])
        self.assertIn("threat intelligence", e["summary"])
        self.assertEqual(auto_actions(inc), [{"action": "block_ip", "target": "203.0.113.7", "asset": "172.30.0.11"}])
        self.assertEqual(auto_actions({**inc, "types": {"Anomaly": 1}}), [])   # rien d'automatisable

    def test_incident_explanation_names_the_source(self):
        """Bug #25 : les alertes gardées par l'incident n'ont pas d'IP source, et l'explication
        de la dernière alerte affichait « 4000 requêtes HTTP en 10 s depuis None »."""
        from app.explain import explain_incident
        from app.incidents import IncidentStore
        store = IncidentStore()
        for i, details in enumerate([{"rule": "R3", "distinct_ports": 80},
                                     {"rule": "R4", "scan_detector": "cep", "scan_alert": "s", "web_alert": "w"},
                                     {"rule": "R6", "requests": 4000}]):
            inc, _ = store.ingest(alert(f"x{i}", ip="198.51.100.9", type_="DoS", dst="172.30.0.11",
                                        details=details))
            e = explain_incident(inc.to_dict())
            self.assertIn("198.51.100.9", e["latest"]["why"], details["rule"])
            self.assertNotIn("None", e["latest"]["why"], details["rule"])
        self.assertIn("172.30.0.11", " ".join(e["latest"]["recommended"]))   # cible de la dernière alerte


class ResponseModelTest(unittest.TestCase):
    def test_signature_detects_tampering(self):
        from app import response
        ev = response.decision_event("0123456789ab", {"action": "block_ip", "target": "203.0.113.7",
                                                      "asset": "172.30.0.10"}, "approve", by="analyste")
        self.assertTrue(response.verify(ev))
        self.assertFalse(response.verify({**ev, "target": "198.51.100.1"}))
        self.assertFalse(response.verify({**ev, "sig": "0" * 64}))
        self.assertFalse(response.verify(ev, key=b"k" * 40))           # autre secret
        self.assertFalse(response.verify({k: v for k, v in ev.items() if k != "sig"}))

    def test_protected_targets_and_ttl_bounds(self):
        from app import response
        self.assertIsNone(response.check_target("203.0.113.7"))
        self.assertIn("protégée", response.check_target("172.30.0.10"))
        self.assertIn("protégée", response.check_target("127.0.0.1"))
        self.assertEqual(response.check_target("pas-une-ip"), "adresse IP invalide")
        p = {"action": "block_ip", "target": "203.0.113.7", "asset": "172.30.0.10"}
        self.assertEqual(response.decision_event("0123456789ab", p, "approve", "a", ttl_s=10**9)["ttl_s"],
                         response.MAX_TTL_S)

    def test_store_lifecycle(self):
        from app import response
        store = response.ResponseStore()
        p = {"action": "block_ip", "target": "203.0.113.7", "asset": "172.30.0.10"}
        [a] = store.for_incident("0123456789ab", [p])
        self.assertEqual(a["status"], "proposed")
        d = response.decision_event("0123456789ab", p, "approve", by="analyste")
        store.apply(d)
        store.apply(response.result_event(d, "executed", "ok", expires_at=123))
        [a] = store.for_incident("0123456789ab", [p])
        self.assertEqual((a["status"], a["expires_at"]), ("executed", 123))
        self.assertEqual([h["status"] for h in a["history"]], ["approved", "executed"])
        [a] = store.for_incident("0123456789ab", [{**p, "target": "172.30.0.20"}])
        self.assertEqual(a["status"], "unavailable")


@unittest.skipUnless(DEPS, "fastapi / httpx / aiokafka absents")
class ResponderTest(unittest.IsolatedAsyncioTestCase):
    async def test_approve_writes_blocklist_and_waits_for_firewall(self):
        from app import responder, response

        class P:
            def __init__(self):
                self.sent = []

            async def send_and_wait(self, topic, value, key=None):
                self.sent.append(json.loads(value))

        with tempfile.TemporaryDirectory() as d:
            responder.BLOCKLIST_DIR = Path(d)
            responder.APPLY_TIMEOUT_S = 1.0
            r = responder.Responder(P())
            p = {"action": "block_ip", "target": "203.0.113.7", "asset": "172.30.0.10"}
            ev = response.decision_event("0123456789ab", p, "approve", by="analyste")
            # pare-feu absent : échec après le délai, liste vidée
            await r.handle(ev, replaying=False)
            self.assertEqual(r.producer.sent[-1]["status"], "failed")
            self.assertEqual(json.loads(Path(d, "blocklist.json").read_text())["entries"], [])
            # pare-feu qui confirme
            Path(d, "applied-172.30.0.10.json").write_text(json.dumps(
                {"version": 10**15, "ips": ["203.0.113.7"], "at": 0}))
            await r.handle(ev, replaying=False)
            self.assertEqual(r.producer.sent[-1]["status"], "executed")
            self.assertTrue(response.verify(r.producer.sent[-1]))
            entries = json.loads(Path(d, "blocklist.json").read_text())["entries"]
            self.assertEqual(entries[0]["ip"], "203.0.113.7")
            # cible protégée et événement non signé : refusés
            bad = response.decision_event("0123456789ab", {**p, "target": "172.30.0.20"}, "approve", by="a")
            await r.handle(bad, replaying=False)
            self.assertIn("protégée", r.producer.sent[-1]["detail"])
            n = len(r.producer.sent)
            await r.handle({**ev, "sig": "x"}, replaying=False)
            self.assertEqual(len(r.producer.sent), n)


@unittest.skipUnless(DEPS, "fastapi / httpx / aiokafka absents")
class P2ApiTest(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient

        from app import main, response
        from app.incidents import IncidentStore
        from app.security import Auth
        from app.threat_intel import ThreatIntel

        self.dir = tempfile.TemporaryDirectory()
        Path(self.dir.name, "feed.csv").write_text(FEED, encoding="utf-8")
        main.intel = ThreatIntel(self.dir.name)
        main.store = IncidentStore()
        main.actions = response.ResponseStore()
        main.state["replay_done"] = True

        class P:
            def __init__(self):
                self.sent = []

            async def send_and_wait(self, topic, value, key=None):
                self.sent.append((topic, json.loads(value)))

        main.producer = P()
        main.auth = Auth()
        self.main = main
        self.client = TestClient(main.app)
        self.analyst = self.token("analyste", "test-analyst-pw")
        self.viewer = self.token("lecteur", "test-viewer-pw")

    def tearDown(self):
        self.dir.cleanup()

    def token(self, user, pw):
        return {"Authorization": "Bearer " + self.client.post(
            "/api/auth/login", json={"username": user, "password": pw}).json()["token"]}

    def ingest(self, a):
        import asyncio
        asyncio.run(self.main.handle_alert(a, int(time.time() * 1000), live=False))

    def test_alert_is_enriched_and_explained(self):
        self.ingest(alert("a1", ip="198.51.100.23", severity="medium"))
        [inc] = self.client.get("/api/incidents", headers=self.viewer).json()
        self.assertEqual(inc["threat_intel"]["ip"]["category"], "botnet")
        self.assertEqual(inc["severity"], "high")
        e = self.client.get(f"/api/incidents/{inc['id']}/explain", headers=self.viewer).json()
        self.assertIn("botnet", e["summary"])
        self.assertIn("seuil R1", e["alerts"][0]["why"])
        self.assertEqual(e["actions"][0]["status"], "proposed")
        self.assertTrue(e["response_enabled"])

    def test_action_needs_analyst_and_valid_transition(self):
        self.ingest(alert("a1", ip="203.0.113.7"))
        [inc] = self.client.get("/api/incidents", headers=self.viewer).json()
        aid = self.client.get(f"/api/incidents/{inc['id']}/explain", headers=self.viewer).json()["actions"][0][
            "action_id"]
        url = f"/api/incidents/{inc['id']}/actions/{aid}"
        self.assertEqual(self.client.post(url, json={"decision": "approve"}, headers=self.viewer).status_code, 403)
        self.assertEqual(self.client.post(url, json={"decision": "revoke"}, headers=self.analyst).status_code, 409)
        self.assertEqual(self.client.post(url, json={"decision": "boom"}, headers=self.analyst).status_code, 422)
        r = self.client.post(url, json={"decision": "approve", "note": "hydra"}, headers=self.analyst)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["status"], "approved")
        topic, event = self.main.producer.sent[-1]
        self.assertEqual((topic, event["by"], event["target"]), ("response-actions", "analyste", "203.0.113.7"))
        from app import response
        self.assertTrue(response.verify(event))
        # déjà approuvée : une 2e approbation est refusée
        self.assertEqual(self.client.post(url, json={"decision": "approve"}, headers=self.analyst).status_code, 409)
        # action inventée
        self.assertEqual(self.client.post(f"/api/incidents/{inc['id']}/actions/0123456789ab",
                                          json={"decision": "approve"}, headers=self.analyst).status_code, 404)

    def test_protected_source_cannot_be_blocked(self):
        self.ingest(alert("a1", ip="172.30.0.20"))
        [inc] = self.client.get("/api/incidents", headers=self.viewer).json()
        [a] = self.client.get(f"/api/incidents/{inc['id']}/explain", headers=self.viewer).json()["actions"]
        self.assertEqual(a["status"], "unavailable")
        r = self.client.post(f"/api/incidents/{inc['id']}/actions/{a['action_id']}",
                             json={"decision": "approve"}, headers=self.analyst)
        self.assertEqual(r.status_code, 409)

    def test_asset_risk_and_threat_intel_endpoints(self):
        self.ingest(alert("a1", ip="203.0.113.7", severity="critical", dst="172.30.0.11"))
        rows = self.client.get("/api/assets/risk", headers=self.viewer).json()
        self.assertEqual(rows[0]["ip"], "172.30.0.11")
        self.assertGreater(rows[0]["score"], 0)
        ti = self.client.get("/api/threat-intel", headers=self.viewer).json()
        self.assertEqual((ti["ips"], ti["networks"], ti["domains"]), (1, 2, 1))
        self.assertEqual(self.client.get("/api/assets/risk").status_code, 401)


if __name__ == "__main__":
    unittest.main()
