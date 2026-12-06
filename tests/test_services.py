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

    def test_flow_marker_reaches_the_event_but_not_the_model(self):
        """first_pkt_ack (bug n° 24) traverse la normalisation pour R3, hors des features du modèle."""
        import json

        from cyberstream_common.features import CANONICAL_FEATURES
        from cyberstream_common.parsers import normalize_record

        shipper = load_flow_shipper()
        flow = shipper.convert({"src_ip": "172.30.0.11", "dst_ip": "172.30.0.66", "src_port": "80",
                                "dst_port": "51234", "protocol": "6", "timestamp": "2026-12-10 14:32:05",
                                "flow_duration": "35.0", "first_pkt_ack": "1", "inconnue": "2"})
        envelope = json.dumps({"message": json.dumps(flow), "fields": {"topic": "raw-netflow"}})
        kind, _key, payload = normalize_record("raw-netflow", 0, 8, envelope)
        self.assertEqual(kind, "ok")
        self.assertEqual(json.loads(payload)["features"], {"flow_duration": 35.0, "first_pkt_ack": 1.0})
        self.assertNotIn("first_pkt_ack", CANONICAL_FEATURES)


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


@unittest.skipUnless(HAS_CIC, "cicflowmeter absent (image flowmeter)")
class JavaFeaturesPatchTest(unittest.TestCase):
    """Les flux exportés suivent CICFlowMeter Java (cic_java.py), comme CIC-IDS2017."""

    @staticmethod
    def frame(src, dst, sport, dport, flags, t, **tcp_options):
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether

        built = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst)
                 / TCP(sport=sport, dport=dport, flags=flags, **tcp_options))
        packet = Ether(bytes(built))          # champs calculés : ihl, len, dataofs
        packet.time = t
        return packet

    def setUp(self):
        self.shipper = load_flow_shipper()

    def test_scan_probe_has_dataset_values(self):
        self.shipper.patch_java_features()
        from cicflowmeter.features.context import PacketDirection
        from cicflowmeter.flow import Flow

        syn = self.frame("172.30.0.66", "172.30.0.10", 40000, 22, "S", 100.0, options=[("MSS", 1460)])
        rst = self.frame("172.30.0.10", "172.30.0.66", 22, 40000, "RA", 100.000128)
        flow = Flow(syn, PacketDirection.FORWARD)
        flow.add_packet(syn, PacketDirection.FORWARD)
        flow.add_packet(rst, PacketDirection.REVERSE)
        data = flow.get_data()
        # valeurs des 70 flux PortScan de CIC-IDS2017 dont la sonde n'a que l'option MSS
        self.assertEqual((data["totlen_fwd_pkts"], data["totlen_bwd_pkts"]), (2, 6))
        self.assertEqual((data["fwd_header_len"], data["bwd_header_len"]), (24, 20))
        self.assertAlmostEqual(data["pkt_len_mean"], 10 / 3, places=3)
        self.assertAlmostEqual(data["pkt_len_std"], 2.309, places=3)
        self.assertAlmostEqual(data["flow_duration"], 128, places=0)
        self.assertEqual(data["first_pkt_ack"], 0)        # ouverture de connexion : SYN sans ACK

    def test_flow_starting_with_syn_ack_is_marked(self):
        """Sous charge, la capture perd des SYN : le flux commence par le SYN-ACK du serveur."""
        self.shipper.patch_java_features()
        from cicflowmeter.features.context import PacketDirection
        from cicflowmeter.flow import Flow

        synack = self.frame("172.30.0.11", "172.30.0.66", 80, 51234, "SA", 50.0)
        ack = self.frame("172.30.0.66", "172.30.0.11", 51234, 80, "A", 50.0002)
        flow = Flow(synack, PacketDirection.FORWARD)
        flow.add_packet(synack, PacketDirection.FORWARD)
        flow.add_packet(ack, PacketDirection.REVERSE)
        self.assertEqual(flow.get_data()["first_pkt_ack"], 1)

    def test_flow_is_closed_on_first_fin(self):
        from types import SimpleNamespace

        self.shipper.patch_flow_session()
        import cicflowmeter.flow_session as fs

        written = []
        session = fs.FlowSession.__new__(fs.FlowSession)
        session.output_mode, session.flows, session.packets_count = "csv", {}, 0
        session.output_writer = SimpleNamespace(write=written.append)
        a, b = ("172.30.0.66", 41000), ("172.30.0.10", 22)
        for src, dst, flags, t in ((a, b, "S", 1.0), (b, a, "SA", 1.001), (a, b, "FA", 1.002)):
            session.on_packet_received(self.frame(src[0], dst[0], src[1], dst[1], flags, t))
        self.assertEqual(len(written), 1)                     # exporté sur le FIN, sans attendre
        self.assertEqual((written[0]["tot_fwd_pkts"], written[0]["tot_bwd_pkts"]), (2, 1))
        self.assertEqual(session.flows, {})
        # FIN de l'autre côté : nouveau flux, qui n'est pas fermé (CICFlowMeter fait pareil)
        session.on_packet_received(self.frame(b[0], a[0], b[1], a[1], "FA", 1.003))
        self.assertEqual((len(written), len(session.flows)), (1, 1))
        self.assertEqual(written[0]["first_pkt_ack"], 0)
        # Ce reste de connexion va du port du serveur vers le port éphémère du client et
        # commence par un ACK : marqué, R3 ne le compte pas comme un scan (bug n° 24)
        session.garbage_collect(1.003 + self.shipper.IDLE_S + 1)
        self.assertEqual(len(written), 2)
        self.assertEqual((written[1]["src_ip"], int(written[1]["dst_port"])), (b[0], a[1]))
        self.assertEqual(written[1]["first_pkt_ack"], 1)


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
