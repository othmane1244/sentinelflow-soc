"""Corrélation au-delà de l'IP source (P1.2) : campagnes et kill chain."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "api")]

from app.correlation import CAMPAIGN_MIN_SOURCES, CAMPAIGN_WINDOW_MS, Correlator  # noqa: E402
from app.incidents import IncidentStore  # noqa: E402


def alert(aid, ip, ts, type_="AuthFailures", severity="low", dst="172.30.0.10", user="admin"):
    return {"alert_id": aid, "src_ip": ip, "dst_ip": dst, "ts_ms": ts, "type": type_, "severity": severity,
            "detector": "cep", "details": {"user": user} if user else {}}


class CampaignTest(unittest.TestCase):
    def test_distributed_brute_force_becomes_a_campaign(self):
        """10 IP, chacune sous le seuil de R1, sur le même compte : une campagne."""
        c = Correlator()
        for i in range(10):
            c.observe(alert(f"a{i}", f"203.0.113.{i}", 1_000 + i * 1_000), "")
        camps = c.listing()
        kinds = {x["kind"] for x in camps}
        self.assertEqual(kinds, {"asset", "account"})
        account = next(x for x in camps if x["kind"] == "account")
        self.assertEqual(account["target"], "admin@172.30.0.10")
        self.assertEqual(account["sources"], 10)
        self.assertEqual(account["severity"], "medium")          # low relevé d'un niveau

    def test_single_source_is_not_a_campaign(self):
        c = Correlator()
        for i in range(50):
            c.observe(alert(f"a{i}", "203.0.113.1", i * 1_000), "")
        self.assertEqual(c.listing(), [])

    def test_threshold_and_window(self):
        c = Correlator()
        for i in range(CAMPAIGN_MIN_SOURCES - 1):
            c.observe(alert(f"a{i}", f"203.0.113.{i}", 0), "")
        self.assertEqual(c.listing(), [])
        # une 3e source, mais bien après la fenêtre : les deux premières ne comptent plus
        c.observe(alert("late", "203.0.113.99", CAMPAIGN_WINDOW_MS + 60_000), "")
        self.assertEqual(c.listing(), [])

    def test_ddos_on_same_asset(self):
        c = Correlator()
        for i in range(5):
            c.observe(alert(f"d{i}", f"198.51.100.{i}", i, type_="DDoS", severity="high", user=None), f"inc{i}")
        camp = c.listing()[0]
        self.assertEqual((camp["kind"], camp["target"], camp["family"]), ("asset", "172.30.0.10", "dos"))
        self.assertEqual(camp["severity"], "critical")
        self.assertEqual(len(camp["incidents"]), 5)

    def test_different_targets_are_separate(self):
        c = Correlator()
        for i in range(3):
            c.observe(alert(f"w{i}", f"198.51.100.{i}", i, type_="WebAttack", severity="high",
                            dst=f"172.30.0.{20 + i}", user=None), "")
        self.assertEqual(c.listing(), [])


class KillChainTest(unittest.TestCase):
    def test_progression_scan_then_access(self):
        store = IncidentStore()
        store.ingest(alert("s", "172.30.0.66", 0, type_="PortScan", severity="medium", user=None))
        store.ingest(alert("b", "172.30.0.66", 10_000, type_="BruteForce", severity="high"))
        incident, _ = store.ingest(alert("c", "172.30.0.66", 20_000, type_="AccountCompromise",
                                         severity="critical"))
        d = incident.to_dict()
        self.assertEqual(d["kill_chain"], ["Reconnaissance", "Accès aux identifiants", "Accès initial"])
        self.assertTrue(d["progression"])

    def test_single_stage_is_not_progression(self):
        store = IncidentStore()
        incident, _ = store.ingest(alert("x", "172.30.0.66", 0, type_="DoS", severity="high", user=None))
        self.assertFalse(incident.to_dict()["progression"])


if __name__ == "__main__":
    unittest.main()
