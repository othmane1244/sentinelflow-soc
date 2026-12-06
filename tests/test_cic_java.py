"""Features calculées comme CICFlowMeter Java (ingestion/netflow/cic_java.py).

Les valeurs attendues des deux premiers tests sont celles de flux réels de CIC-IDS2017
(data/processed/train.parquet, classe PortScan, 1 paquet aller et 1 retour) :
- sonde SYN avec en-tête TCP de 40 octets puis RST-ACK : 243 flux ont totlen_fwd 0,
  totlen_bwd 6, fwd_header_len 40, bwd_header_len 20, pkt_len_mean 2, pkt_len_std 3,464,
  pkt_len_var 12 ;
- sonde avec en-tête de 24 octets (option MSS seule) : 70 flux ont totlen_fwd 2,
  pkt_len_mean 3,333, pkt_len_std 2,309, pkt_len_var 5,333, pkt_size_avg 5,
  fwd_act_data_pkts 0.

Bibliothèque standard seule :
    python -m unittest discover -s tests -p test_cic_java.py
"""
import importlib.util
import math
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location("cic_java", ROOT / "ingestion" / "netflow" / "cic_java.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["cic_java"] = module
    spec.loader.exec_module(module)
    return module


cj = load()
Pkt = cj.Pkt


def tcp(t, forward, header, payload=0):
    return Pkt(t, forward, 20 + header + payload, 20, header)


class PortScanFromDatasetTest(unittest.TestCase):
    def test_syn_probe_with_options_then_rst(self):
        f = cj.java_features([tcp(0.0, True, 40), tcp(0.000128, False, 20)])
        expected = {
            "totlen_fwd_pkts": 0, "totlen_bwd_pkts": 6,            # RST de 54 octets complété à 60
            "fwd_header_len": 40, "bwd_header_len": 20, "fwd_seg_size_min": 40,
            "pkt_len_min": 0, "pkt_len_max": 6, "pkt_len_mean": 2,  # (0 + 0 + 6) / 3
            "pkt_len_var": 12, "pkt_size_avg": 3, "fwd_act_data_pkts": 0, "down_up_ratio": 1,
            "flow_duration": 128, "flow_iat_mean": 128, "flow_iat_std": 0,
            "flow_byts_s": 6 / 128e-6, "flow_pkts_s": 2 / 128e-6,
            "fwd_iat_tot": 0, "active_mean": 0, "idle_mean": 0,
        }
        for key, value in expected.items():
            self.assertAlmostEqual(f[key], value, places=3, msg=key)
        self.assertAlmostEqual(f["pkt_len_std"], math.sqrt(12), places=3)

    def test_syn_probe_mss_only(self):
        f = cj.java_features([tcp(0.0, True, 24), tcp(0.0001, False, 20)])
        self.assertEqual(f["totlen_fwd_pkts"], 2)                   # trame de 58 octets complétée
        self.assertAlmostEqual(f["pkt_len_mean"], 10 / 3, places=3)
        self.assertAlmostEqual(f["pkt_len_std"], 2.309, places=3)
        self.assertAlmostEqual(f["pkt_len_var"], 16 / 3, places=3)
        self.assertEqual(f["pkt_size_avg"], 5)                      # (2 + 2 + 6) / 2
        self.assertEqual(f["fwd_act_data_pkts"], 0)                 # premier paquet jamais compté


class ConventionsTest(unittest.TestCase):
    def test_http_exchange(self):
        packets = [
            tcp(0.0, True, 40),                 # SYN
            tcp(0.0005, False, 40),             # SYN-ACK
            tcp(0.001, True, 32),               # ACK (horodatage TCP : 66 octets, pas de bourrage)
            tcp(0.002, True, 32, 300),          # GET
            tcp(0.003, False, 32, 1000),        # réponse
        ]
        f = cj.java_features(packets)
        self.assertEqual((f["tot_fwd_pkts"], f["tot_bwd_pkts"]), (3, 2))
        self.assertAlmostEqual(f["fwd_pkt_len_mean"], 100)
        self.assertAlmostEqual(f["fwd_pkt_len_std"], math.sqrt(30000), places=3)   # n - 1
        self.assertEqual(f["fwd_act_data_pkts"], 1)
        self.assertEqual(f["down_up_ratio"], 0)                     # 2 // 3
        self.assertEqual((f["fwd_header_len"], f["bwd_header_len"], f["fwd_seg_size_min"]), (104, 72, 32))
        self.assertAlmostEqual(f["flow_iat_mean"], 750)
        self.assertAlmostEqual(f["flow_iat_std"], math.sqrt(250000 / 3), places=3)
        self.assertAlmostEqual(f["fwd_iat_tot"], 2000)
        self.assertAlmostEqual(f["bwd_iat_mean"], 2500)
        self.assertAlmostEqual(f["flow_byts_s"], 1300 / 0.003, places=1)

    def test_active_idle_with_5s_timeout(self):
        f = cj.java_features([tcp(t, True, 20) for t in (0, 1, 8, 9, 20)])
        self.assertEqual((f["active_mean"], f["active_std"]), (1e6, 0))
        self.assertEqual((f["idle_min"], f["idle_max"], f["idle_mean"]), (7e6, 11e6, 9e6))
        self.assertAlmostEqual(f["idle_std"], math.sqrt(8e12), places=0)
        short = cj.java_features([tcp(t, True, 20) for t in (0, 1, 4.9)])
        self.assertEqual((short["active_mean"], short["idle_mean"]), (0, 0))

    def test_offloaded_super_packet_is_split_at_mtu(self):
        f = cj.java_features([tcp(0.0, True, 32), tcp(0.01, False, 32, 4000)])
        self.assertEqual(f["tot_bwd_pkts"], 3)                      # 1448 + 1448 + 1104
        self.assertEqual(f["totlen_bwd_pkts"], 4000)
        self.assertEqual(f["bwd_pkt_len_max"], 1448)
        self.assertEqual(f["bwd_header_len"], 96)

    def test_zero_duration_flow(self):
        f = cj.java_features([tcp(5.0, True, 40)])
        self.assertEqual((f["flow_duration"], f["flow_pkts_s"], f["flow_byts_s"]), (0, 0, 0))
        self.assertEqual(f["tot_bwd_pkts"], 0)
        self.assertEqual(cj.java_features([]), {})

    def test_udp_payload(self):
        f = cj.java_features([Pkt(0.0, True, 20 + 8 + 45, 20, 8), Pkt(0.03, False, 20 + 8 + 78, 20, 8)])
        self.assertEqual((f["totlen_fwd_pkts"], f["totlen_bwd_pkts"]), (45, 78))
        self.assertEqual(f["fwd_act_data_pkts"], 0)


if __name__ == "__main__":
    unittest.main()
