"""Tests unitaires du code partagé (parseurs, signatures, gravité, features).

    python -m unittest discover -s tests -v
"""
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))

from cyberstream_common.features import clean_features, map_label, protocol_name  # noqa: E402
from cyberstream_common.parsers import ParseError, normalize_record, parse  # noqa: E402
from cyberstream_common.schema import parse_iso  # noqa: E402
from cyberstream_common.severity import alert_id, bump, ml_alert_type, ml_severity  # noqa: E402
from cyberstream_common.signatures import web_signature  # noqa: E402

NOW = datetime(2026, 12, 10, 15, 0, 0, tzinfo=timezone.utc)


def filebeat(message, **fields):
    return json.dumps({"@timestamp": "2026-12-10T14:32:06.000Z", "message": message, "fields": fields})


class SshParserTest(unittest.TestCase):
    def test_failed_password_iso_syslog(self):
        line = ("2026-12-10T14:32:05.123456+00:00 ssh-target sshd[42]: "
                "Failed password for invalid user oracle from 172.30.0.66 port 51234 ssh2")
        event = parse("raw-ssh", filebeat(line, dst_ip="172.30.0.10"), NOW)
        self.assertEqual(event["action"], "auth_failed")
        self.assertEqual(event["src_ip"], "172.30.0.66")
        self.assertEqual(event["dst_ip"], "172.30.0.10")
        self.assertEqual(event["user"], "oracle")
        self.assertEqual(event["timestamp"], "2026-12-10T14:32:05.123Z")
        self.assertEqual(event["dst_port"], 22)

    def test_accepted_bsd_syslog(self):
        line = "Dec 10 14:33:00 ssh-target sshd[43]: Accepted password for admin from 172.30.0.66 port 51300 ssh2"
        event = parse("raw-ssh", line, NOW)
        self.assertEqual(event["action"], "auth_success")
        self.assertEqual(event["user"], "admin")
        self.assertEqual(event["timestamp"], "2026-12-10T14:33:00.000Z")

    def test_bsd_year_rollover(self):
        line = "Dec 31 23:59:59 h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2"
        event = parse("raw-ssh", line, datetime(2027, 1, 1, 0, 0, 5, tzinfo=timezone.utc))
        self.assertTrue(event["timestamp"].startswith("2026-12-31"))

    def test_irrelevant_sshd_line_is_skipped(self):
        line = "2026-12-10T14:32:05+00:00 ssh-target sshd[42]: Connection closed by 172.30.0.66 port 51234"
        self.assertIsNone(parse("raw-ssh", line, NOW))
        self.assertEqual(normalize_record("raw-ssh", 0, 1, line)[0], "skip")

    def test_other_program_is_skipped(self):
        line = "2026-12-10T14:32:05+00:00 ssh-target CRON[7]: pam_unix(cron:session): session opened"
        self.assertIsNone(parse("raw-ssh", line, NOW))


class WebParserTest(unittest.TestCase):
    LINE = ('172.30.0.66 - - [10/Dec/2026:15:32:05 +0100] "GET /vulnerabilities/sqli/?id=1%27+OR+1%3D1%23'
            '&Submit=Submit HTTP/1.1" 200 4523 "-" "sqlmap/1.8#stable (https://sqlmap.org)"')

    def test_combined_log_with_decoded_sqli(self):
        event = parse("raw-web", filebeat(self.LINE, dst_ip="172.30.0.11", dst_port=80), NOW)
        self.assertEqual(event["action"], "http_request")
        self.assertEqual(event["timestamp"], "2026-12-10T14:32:05.000Z")  # +0100 converti en UTC
        self.assertEqual(event["http"]["method"], "GET")
        self.assertEqual(event["http"]["status"], 200)
        self.assertIn("' OR 1=1#", event["http"]["path"])
        self.assertEqual(event["http"]["signature"], "SQLi")

    def test_malformed_request_line_is_kept(self):
        line = '172.30.0.66 - - [10/Dec/2026:14:32:05 +0000] "\\x16\\x03\\x01" 400 0 "-" "-"'
        event = parse("raw-web", line, NOW)
        self.assertIsNone(event["http"]["method"])
        self.assertEqual(event["http"]["status"], 400)

    def test_garbage_goes_to_dead_letter(self):
        kind, key, payload = normalize_record("raw-web", 2, 99, "ceci n'est pas un log apache")
        self.assertEqual(kind, "dlq")
        self.assertEqual(key, "raw-web")
        error = json.loads(payload)
        self.assertEqual(error["offset"], 99)
        self.assertIn("ParseError", error["error"])


class FlowParserTest(unittest.TestCase):
    FLOW = {"source": "replay", "src_ip": "172.16.0.1", "dst_ip": "192.168.10.50", "dst_port": 80,
            "protocol": 6, "timestamp": "2026-12-10T14:32:05.5Z", "label": "DoS",
            "features": {"flow_duration": 1203, "tot_fwd_pkts": "12", "flow_byts_s": float("inf"),
                         "unknown_feature": 3, "fwd_pkt_len_max": "abc"}}

    def test_replay_flow(self):
        event = parse("raw-netflow", json.dumps(self.FLOW), NOW)
        self.assertEqual(event["source"], "replay")
        self.assertEqual(event["protocol"], "TCP")
        self.assertEqual(event["label"], "DoS")
        self.assertEqual(event["features"], {"flow_duration": 1203.0, "tot_fwd_pkts": 12.0})
        self.assertEqual(event["ts_ms"], 1796913125500)  # 2026-12-10T14:32:05.500Z

    def test_flow_wrapped_by_filebeat(self):
        flow = dict(self.FLOW, source="netflow")
        event = parse("raw-netflow", filebeat(json.dumps(flow)), NOW)
        self.assertEqual(event["source"], "netflow")

    def test_flow_with_invalid_ip_is_rejected(self):
        with self.assertRaises(ParseError):
            parse("raw-netflow", json.dumps(dict(self.FLOW, src_ip="999.1.1.1")), NOW)

    def test_deterministic_event_id(self):
        a = normalize_record("raw-netflow", 3, 1234, json.dumps(self.FLOW))
        b = normalize_record("raw-netflow", 3, 1234, json.dumps(self.FLOW))
        self.assertEqual(a[0], "ok")
        self.assertEqual(a[1], "172.16.0.1")
        self.assertEqual(json.loads(a[2])["event_id"], json.loads(b[2])["event_id"])

    def test_empty_and_unknown_topic(self):
        self.assertEqual(normalize_record("raw-netflow", 0, 0, None)[0], "dlq")
        self.assertEqual(normalize_record("raw-other", 0, 0, "x")[0], "dlq")


class SignatureTest(unittest.TestCase):
    def test_sqli(self):
        for path in ["/a?id=1 UNION SELECT user,password FROM users", "/a?id=1' or '1'='1",
                     "/a?id=1 AND SLEEP(5)", "/a?id=1/**/union/**/all/**/select 1",
                     "/x?q=select * from information_schema.tables"]:
            self.assertEqual(web_signature(path), "SQLi", path)

    def test_xss(self):
        for path in ["/x?name=<script>alert(1)</script>", "/x?name=<img src=x onerror=alert(1)>",
                     "/x?u=javascript:alert(document.cookie)"]:
            self.assertEqual(web_signature(path), "XSS", path)

    def test_evasions_found_by_p13(self):
        cases = {
            "/v/sqli/?id=1%2527%2520OR%25201%253D1%2520--": "SQLi",        # double encodage
            "/v/sqli/?id=1'/**/OR/**/'1'='1": "SQLi",                      # commentaires
            "/v/sqli/?id=1 UNION ALL SELECT NULL,NULL--": "SQLi",
            "/v/fi/?page=../../../../etc/passwd": "Traversal",
            "/v/fi/?page=php://filter/resource=index": "Traversal",
            "/v/exec/?ip=127.0.0.1;cat /etc/passwd": "CmdInjection",
            "/v/exec/?ip=127.0.0.1|whoami": "CmdInjection",
            "/v/exec/?ip=127.0.0.1 && id": "CmdInjection",
            "/v/xss/?name=<svg/onload=alert(1)>": "XSS",
        }
        for path, expected in cases.items():
            self.assertEqual(web_signature(path), expected, path)

    def test_benign_lookalikes_found_by_p13(self):
        for path in ["/search.php?q=union select committee", "/blog.php?title=sleep(8 hours) is enough",
                     "/help.php?q=how to alert(user) by mail", "/profile.php?name=O'Neil",
                     "/club.php?msg=drop table tennis lessons; insert coin",
                     "/a.php?ip=1&id=5&cat=books", "/docs/../img/logo.png"]:
            self.assertIsNone(web_signature(path), path)

    def test_benign_and_scanner(self):
        self.assertIsNone(web_signature("/index.php?page=about", "Mozilla/5.0"))
        self.assertIsNone(web_signature("/search?q=select a union representative"))
        self.assertEqual(web_signature("/", "Nikto/2.5.0"), "Scanner")


class SeverityTest(unittest.TestCase):
    def test_table_of_section_8(self):
        self.assertEqual(ml_severity("DoS", 0.95, True), "critical")
        self.assertEqual(ml_severity("DoS", 0.95, False), "high")
        self.assertEqual(ml_severity("Normal", 0.99, True), "medium")
        self.assertEqual(ml_severity("PortScan", 0.7, False), "low")
        self.assertIsNone(ml_severity("PortScan", 0.5, False))
        self.assertIsNone(ml_severity("Normal", 0.99, False))

    def test_calibrated_thresholds(self):
        # seuils relevés par ml/calibrate.py : 0,8 (low) et 0,97 (high)
        self.assertIsNone(ml_severity("PortScan", 0.7, False, low=0.8, high=0.97))
        self.assertEqual(ml_severity("PortScan", 0.85, False, low=0.8, high=0.97), "low")
        self.assertEqual(ml_severity("DoS", 0.95, False, low=0.8, high=0.97), "low")
        self.assertEqual(ml_severity("DoS", 0.97, True, low=0.8, high=0.97), "critical")
        # sous le seuil low, une anomalie AE reste une alerte medium de type Anomaly
        self.assertEqual(ml_severity("DoS", 0.7, True, low=0.8, high=0.97), "medium")
        self.assertEqual(ml_alert_type("DoS", 0.7, True, low=0.8), "Anomaly")
        self.assertEqual(ml_alert_type("DoS", 0.85, True, low=0.8), "DoS")
        self.assertEqual(ml_alert_type("Normal", 0.99, True), "Anomaly")

    def test_bump_and_ids(self):
        self.assertEqual(bump("high"), "critical")
        self.assertEqual(bump("critical"), "critical")
        self.assertEqual(alert_id("ML", "e1"), alert_id("ML", "e1"))
        self.assertNotEqual(alert_id("ML", "e1"), alert_id("ML", "e2"))


class FeaturesTest(unittest.TestCase):
    def test_label_mapping(self):
        self.assertEqual(map_label(" BENIGN"), "Normal")
        self.assertEqual(map_label("DoS slowloris"), "DoS")
        self.assertEqual(map_label("Web Attack \x96 Sql Injection"), "WebAttack")
        self.assertEqual(map_label("SSH-Patator"), "BruteForce")
        self.assertIsNone(map_label("Heartbleed"))
        self.assertIsNone(map_label(None))

    def test_clean_and_protocol(self):
        self.assertEqual(clean_features({"flow_duration": "5", "x": 1, "flow_iat_max": float("nan")}),
                         {"flow_duration": 5.0})
        self.assertEqual(protocol_name("17"), "UDP")
        self.assertEqual(protocol_name("tcp"), "TCP")

    def test_parse_iso_variants(self):
        self.assertEqual(parse_iso("2026-12-10T14:32:05Z").minute, 32)
        self.assertEqual(parse_iso("2026-12-10 14:32:05.1234567").microsecond, 123456)
        self.assertEqual(parse_iso("2026-12-10T16:32:05+02:00").hour, 16)
        self.assertIsNone(parse_iso("10/12/2026"))


if __name__ == "__main__":
    unittest.main()
