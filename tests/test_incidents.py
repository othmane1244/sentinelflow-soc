"""Tests du regroupement des alertes en incidents (EF-12, fusion des détecteurs)."""
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "common"))
sys.path.insert(0, str(ROOT / "api"))

from app.incidents import IncidentStore  # noqa: E402


def alert(aid, ts, severity="high", type_="BruteForce", detector="cep", ip="172.30.0.66"):
    return {"alert_id": aid, "ts_ms": ts, "severity": severity, "type": type_, "detector": detector,
            "src_ip": ip, "dst_ip": "172.30.0.10", "score": 0.9,
            "mitre": {"technique": "T1110", "name": "Brute Force"}, "evidence": ["e1"], "details": {"rule": "R1"}}


class IncidentStoreTest(unittest.TestCase):
    def test_same_ip_within_5_minutes_is_grouped(self):
        store = IncidentStore()
        first, created = store.ingest(alert("a1", 1_000))
        self.assertTrue(created)
        second, created = store.ingest(alert("a2", 1_000 + 60_000))
        self.assertFalse(created)
        self.assertIs(first, second)
        self.assertEqual(second.count, 2)

    def test_after_5_minutes_new_incident(self):
        store = IncidentStore()
        store.ingest(alert("a1", 0))
        _, created = store.ingest(alert("a2", 6 * 60_000))
        self.assertTrue(created)

    def test_duplicate_alert_is_ignored(self):
        store = IncidentStore()
        store.ingest(alert("a1", 0))
        incident, created = store.ingest(alert("a1", 0))
        self.assertIsNone(incident)

    def test_two_detectors_raise_severity(self):
        store = IncidentStore()
        store.ingest(alert("a1", 0, severity="high", detector="cep"))
        incident, _ = store.ingest(alert("a2", 1000, severity="medium", type_="Anomaly", detector="autoencoder"))
        self.assertEqual(incident.base_severity, "high")
        self.assertEqual(incident.severity, "critical")
        self.assertTrue(incident.to_dict()["fused"])
        self.assertEqual(incident.type, "BruteForce")

    def test_closed_incident_does_not_absorb(self):
        store = IncidentStore()
        incident, _ = store.ingest(alert("a1", 0))
        store.set_status(incident.id, "resolved")
        _, created = store.ingest(alert("a2", 1000))
        self.assertTrue(created)
        with self.assertRaises(ValueError):
            store.set_status(incident.id, "bogus")

    def test_listing_puts_critical_first(self):
        store = IncidentStore()
        store.ingest(alert("a1", 0, severity="low", ip="10.0.0.1"))
        store.ingest(alert("a2", 10, severity="critical", ip="10.0.0.2"))
        store.ingest(alert("a3", 20, severity="medium", ip="10.0.0.3"))
        self.assertEqual([i["severity"] for i in store.listing()], ["critical", "medium", "low"])

    def test_counts_are_not_capped_by_listing(self):
        """La console ne reçoit que 200 incidents (listing) : ses compteurs viennent de counts()."""
        store = IncidentStore()
        for n in range(250):
            store.ingest(alert(f"a{n}", n, ip=f"10.0.{n // 200}.{n % 200 + 1}"))
        store.set_status(store.listing()[0]["id"], "resolved")
        self.assertEqual(len(store.listing()), 200)
        self.assertEqual(store.counts(), {"open": 249, "total": 250})

    def test_duplicate_after_close_is_still_ignored(self):
        store = IncidentStore()
        incident, _ = store.ingest(alert("a1", 0))
        store.set_status(incident.id, "resolved")
        duplicate, _ = store.ingest(alert("a1", 0))     # rejeu après reprise Flink
        self.assertIsNone(duplicate)
        self.assertEqual(len(store.incidents), 1)

    def test_dedup_memory_is_bounded(self):
        import app.incidents as mod

        store = IncidentStore()
        for i in range(mod.MAX_SEEN_IDS + 500):
            store.ingest(alert(f"a{i}", i))
        self.assertEqual(len(store.seen_ids), mod.MAX_SEEN_IDS)
        self.assertNotIn("a0", store.seen_ids)            # les plus anciens sont oubliés
        self.assertEqual(next(iter(store.incidents.values())).count, mod.MAX_SEEN_IDS + 500)
        self.assertFalse(hasattr(next(iter(store.incidents.values())), "alert_ids"))



class StatusPersistenceTest(unittest.TestCase):
    """P0.5 : après un redémarrage, l'API relit le journal incident-status puis rejoue
    les alertes. Elle doit retrouver les mêmes incidents, identifiants et statuts."""

    def run_live(self):
        """Fonctionnement réel : (horodatage Kafka, alerte) et changements de statut entrelacés."""
        store = IncidentStore()
        journal = []
        log = [(1_000, alert("a1", 1_000)), (2_000, alert("a2", 2_000, severity="critical")),
               (2_500, alert("b1", 2_500, ip="10.0.0.9"))]
        for kts, a in log:
            store.ingest(a)
        first = store.open_by_ip["172.30.0.66"]
        # l'analyste prend l'incident puis le résout ; une nouvelle alerte arrive ensuite
        for at, status in ((3_000, "in_progress"), (4_000, "resolved")):
            store.set_status(first, status, by="analyste", at_ms=at)
            journal.append({"incident_id": first, "status": status, "by": "analyste", "at_ms": at, "note": ""})
        later = (5_000, alert("a3", 5_000))
        store.ingest(later[1])
        log.append(later)
        other = store.open_by_ip["10.0.0.9"]
        store.set_status(other, "false_positive", by="analyste", at_ms=6_000)
        journal.append({"incident_id": other, "status": "false_positive", "by": "analyste", "at_ms": 6_000,
                        "note": ""})
        return store, journal, log

    @staticmethod
    def snapshot(store):
        return sorted((i.id, i.src_ip, i.status, i.count, len(i.history)) for i in store.incidents.values())

    def test_restart_rebuilds_same_incidents_and_statuses(self):
        live, journal, log = self.run_live()
        restarted = IncidentStore()
        for event in journal:
            restarted.load_status_event(event)
        for kts, a in log:
            restarted.ingest(a, kafka_ts_ms=kts)
        self.assertEqual(restarted.finish_replay(), (1, 0))      # le faux positif, après la dernière alerte
        self.assertEqual(self.snapshot(restarted), self.snapshot(live))
        statuses = sorted(i.status for i in restarted.incidents.values())
        self.assertEqual(statuses, ["false_positive", "new", "resolved"])   # a3 a ouvert un nouvel incident

    def test_partitions_replayed_out_of_order(self):
        """Les partitions avancent à des vitesses différentes : l'IP 10.0.0.9 est rejouée
        en entier avant l'autre. Le résultat ne doit pas changer."""
        live, journal, log = self.run_live()
        restarted = IncidentStore()
        for event in journal:
            restarted.load_status_event(event)
        for kts, a in sorted(log, key=lambda e: e[1]["src_ip"] != "10.0.0.9"):
            restarted.ingest(a, kafka_ts_ms=kts)
        restarted.finish_replay()
        self.assertEqual(self.snapshot(restarted), self.snapshot(live))

    def test_status_history_records_who_and_when(self):
        live, _, _ = self.run_live()
        resolved = next(i for i in live.incidents.values() if i.status == "resolved")
        self.assertEqual([(h["from"], h["status"], h["by"]) for h in resolved.history],
                         [("new", "in_progress", "analyste"), ("in_progress", "resolved", "analyste")])


if __name__ == "__main__":
    unittest.main()
