"""Tests unitaires de l'API (statistiques), de l'indexeur et de la capture CICFlowMeter."""
import importlib.util
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "api")]

HAS_PROM = importlib.util.find_spec("prometheus_client") is not None
HAS_API_DEPS = all(importlib.util.find_spec(m) is not None for m in ("httpx", "aiokafka"))


def load_flow_shipper():
    spec = importlib.util.spec_from_file_location("flow_shipper", ROOT / "ingestion" / "netflow" / "flow_shipper.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FlowShipperTest(unittest.TestCase):
    def test_convert_csv_row(self):
        shipper = load_flow_shipper()
        row = {"src_ip": "172.30.0.66", "dst_ip": "172.30.0.10", "src_port": "51000", "dst_port": "22",
               "protocol": "6", "timestamp": "2026-12-10 14:32:05", "flow_duration": "1203.0",
               "tot_fwd_pkts": "12", "fwd_pkts_b_avg": "abc"}
        before = time.time()
        flow = shipper.convert(row)
        self.assertEqual(flow["source"], "netflow")
        self.assertEqual(flow["flow_start"], "2026-12-10T14:32:05.000Z")
        # horodatage = instant de l'export (sinon le flux arrive derrière le watermark Flink)
        from datetime import datetime, timezone
        exported = datetime.strptime(flow["timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        self.assertLess(abs(exported.timestamp() - before), 5)
        self.assertEqual(flow["features"], {"flow_duration": 1203.0, "tot_fwd_pkts": 12.0})

    def test_converted_flow_is_accepted_by_parser(self):
        import json

        from cyberstream_common.parsers import normalize_record

        shipper = load_flow_shipper()
        flow = shipper.convert({"src_ip": "172.30.0.66", "dst_ip": "172.30.0.11", "dst_port": "80",
                                "protocol": "6", "timestamp": "2026-12-10 14:32:05", "syn_flag_cnt": "1"})
        envelope = json.dumps({"message": json.dumps(flow), "fields": {"topic": "raw-netflow"}})
        kind, key, payload = normalize_record("raw-netflow", 0, 7, envelope)
        self.assertEqual((kind, key), ("ok", "172.30.0.66"))
        self.assertEqual(json.loads(payload)["protocol"], "TCP")


HAS_CIC = importlib.util.find_spec("cicflowmeter") is not None


@unittest.skipUnless(HAS_CIC, "cicflowmeter absent (image flowmeter)")
class FlowSessionPatchTest(unittest.TestCase):
    """Le flux doit être exporté après FLOW_IDLE_S d'inactivité, pas après 240 s."""

    def test_idle_flow_is_exported(self):
        from types import SimpleNamespace

        shipper = load_flow_shipper()
        shipper.patch_flow_session()
        import cicflowmeter.flow_session as fs

        written = []
        session = fs.FlowSession.__new__(fs.FlowSession)
        session.output_writer = SimpleNamespace(write=written.append)
        now = time.time()
        session.flows = {
            ("idle", 0): SimpleNamespace(latest_timestamp=now - shipper.IDLE_S - 1, duration=0.5,
                                         get_data=lambda: {"id": "idle"}),
            ("busy", 0): SimpleNamespace(latest_timestamp=now, duration=1.0, get_data=lambda: {"id": "busy"}),
            ("long", 0): SimpleNamespace(latest_timestamp=now, duration=shipper.ACTIVE_S + 1,
                                         get_data=lambda: {"id": "long"}),
        }
        session.garbage_collect(now)
        self.assertEqual(sorted(d["id"] for d in written), ["idle", "long"])
        self.assertEqual(list(session.flows), [("busy", 0)])
        self.assertEqual(fs.EXPIRED_UPDATE, shipper.IDLE_S)


@unittest.skipUnless(HAS_PROM, "prometheus_client absent")
class StatsTest(unittest.TestCase):
    def test_snapshot(self):
        from app.stats import Stats

        stats = Stats()
        now = int(time.time() * 1000)
        stats.add_alert({"ts_ms": now - 1500, "severity": "high", "type": "BruteForce", "detector": "cep",
                         "mitre": {"technique": "T1110", "name": "Brute Force"}}, live=True)
        stats.add_alert({"ts_ms": now - 2 * 3600 * 1000, "severity": "low", "type": "PortScan",
                         "detector": "classifier", "mitre": {}}, live=False)
        stats.add_events(500)
        snap = stats.snapshot()
        self.assertEqual(snap["alerts_last_hour"]["high"], 1)
        self.assertEqual(snap["alerts_last_hour"]["low"], 0)  # plus d'une heure : purgée
        self.assertGreaterEqual(snap["latency_ms"]["avg"], 1500)
        self.assertEqual(snap["latency_ms"]["samples"], 1)    # l'alerte relue ne compte pas
        self.assertEqual(snap["mitre"]["T1110"]["count"], 1)
        self.assertEqual(snap["mitre"]["T1110"]["name"], "Brute Force")
        self.assertEqual(len(snap["series"]), 120)

    def test_counts_are_exact_beyond_200k(self):
        """L'ancienne file de 200 000 entrées plafonnait le compte de la dernière heure."""
        from app.stats import Stats

        stats = Stats()
        now = int(time.time() * 1000)
        for i in range(250_000):
            stats.add_alert({"ts_ms": now - (i % 3_000_000), "severity": "high", "type": "DoS",
                             "detector": "classifier", "mitre": {}}, live=False)
        snap = stats.snapshot()
        self.assertEqual(snap["alerts_last_hour"]["high"], 250_000)
        self.assertLessEqual(len(stats.buckets), 61)       # mémoire bornée : un seau par minute


@unittest.skipUnless(HAS_API_DEPS, "httpx / aiokafka absents")
class IndexerTest(unittest.TestCase):
    def test_routing_and_ids(self):
        from app.indexer import to_action

        meta, doc = to_action("events-normalized", {"event_id": "e1", "timestamp": "2026-12-10T14:32:05.000Z",
                                                     "features": None})
        self.assertEqual(meta["index"], {"_index": "events-2026.12.10", "_id": "e1"})
        self.assertNotIn("features", doc)
        meta, _ = to_action("alerts", {"alert_id": "a1"})
        self.assertEqual(meta["index"], {"_index": "alerts", "_id": "a1"})
        meta, _ = to_action("ip-features", {"src_ip": "1.2.3.4", "window_start": "2026-12-10T14:32:00",
                                            "window_end": "2026-12-10T14:33:00"})
        self.assertEqual(meta["index"]["_index"], "ip-features-2026.12.10")
        self.assertIsNone(to_action("raw-ssh", {}))

    def test_kafka_codecs_available(self):
        """Un lot lz4 dans un topic ne doit pas arrêter l'indexeur ni l'API."""
        from aiokafka.codec import has_lz4, has_snappy, has_zstd

        self.assertTrue(has_lz4() and has_snappy() and has_zstd())


if __name__ == "__main__":
    unittest.main()
