"""Capture du trafic du labo avec CICFlowMeter et conversion en lignes JSON (EF-02).

Ce conteneur partage l'espace réseau de l'attaquant (aucun accès à Kafka :
le labo est isolé). cicflowmeter écrit /flows/flows.csv ; un fil d'exécution
suit ce CSV et écrit /flows/flows.jsonl, que Filebeat envoie dans le topic
raw-netflow. Le job de normalisation lit ce JSON comme un flux rejoué.

cicflowmeter 0.1.9 ouvre son CSV sans jamais vider le tampon : les flux
n'apparaîtraient que par paquets de ~8 Ko. On le lance donc dans ce processus
en remplaçant sa méthode d'écriture par une version qui vide le fichier à
chaque flux.

Les features sont recalculées selon les conventions du CICFlowMeter Java qui a
produit CIC-IDS2017 (cic_java.py) : charge utile au lieu de la trame, en-tête TCP,
écarts-types d'échantillon, découpage des super-paquets TSO/GRO, etc. Comme dans
CICFlowMeter, un flux TCP se termine sur son premier FIN : les paquets suivants
(FIN de l'autre côté, dernier ACK) ouvrent un nouveau flux. Le marqueur first_pkt_ack
signale ces restes de connexions à la règle R3 (first_packet_ack).
"""
from __future__ import annotations

import csv
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)  # cic_java.py est à côté de ce script

IFACE = os.getenv("FLOW_IFACE", "eth0")
OUT_DIR = os.getenv("FLOW_DIR", "/flows")
CSV_PATH = os.path.join(OUT_DIR, "flows.csv")
JSONL_PATH = os.path.join(OUT_DIR, "flows.jsonl")
META = ("src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp")
IDLE_S = float(os.getenv("FLOW_IDLE_S", "3"))       # inactivité avant export d'un flux
ACTIVE_S = float(os.getenv("FLOW_ACTIVE_S", "30"))  # durée max avant export (flux longs, DoS)


def to_iso(value: Optional[str]) -> str:
    """cicflowmeter écrit « 2026-12-10 14:32:05 » en heure locale du conteneur (UTC)."""
    dt = datetime.now(timezone.utc)
    if value:
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
                break
            except ValueError:
                continue
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def convert(flow: dict) -> dict:
    features = {}
    for key, value in flow.items():
        if key in META:
            continue
        try:
            features[key] = float(value)
        except (TypeError, ValueError):
            continue
    return {
        "source": "netflow",
        "src_ip": flow.get("src_ip"),
        "dst_ip": flow.get("dst_ip"),
        "src_port": flow.get("src_port"),
        "dst_port": flow.get("dst_port"),
        "protocol": flow.get("protocol"),
        # Horodatage = export du flux (sa fin), pas son début : un flux n'est connu
        # qu'une fois terminé, et daté de son début il arriverait derrière le
        # watermark de Flink (2 s) et serait écarté des fenêtres (R3).
        "timestamp": to_iso(None),
        "flow_start": to_iso(flow.get("timestamp")),
        "features": features,
    }


def follow_csv() -> None:
    """Suit le CSV (équivalent de `tail -F` avec en-tête) et écrit le JSONL."""
    while not os.path.exists(CSV_PATH):
        time.sleep(0.5)
    with open(CSV_PATH, newline="") as src, open(JSONL_PATH, "a", encoding="utf-8") as out:
        header, buffer = None, ""
        while True:
            chunk = src.readline()
            if not chunk:
                time.sleep(0.2)
                continue
            buffer += chunk
            if not buffer.endswith("\n"):
                continue  # ligne encore incomplète
            line, buffer = buffer.rstrip("\r\n"), ""
            if not line:
                continue
            row = next(csv.reader([line]))
            if header is None:
                header = row
                continue
            if len(row) == len(header):
                out.write(json.dumps(convert(dict(zip(header, row))), separators=(",", ":")) + "\n")
                out.flush()


def packet_info(packet, forward: bool):
    """Paquet scapy -> cic_java.Pkt (longueurs lues dans les en-têtes IP et TCP/UDP)."""
    from cic_java import Pkt

    ip = packet["IP"]
    if "TCP" in packet:
        l4 = int(packet["TCP"].dataofs) * 4
    elif "UDP" in packet:
        l4 = 8
    else:
        l4 = 0
    return Pkt(float(packet.time), forward, int(ip.len), int(ip.ihl) * 4, l4)


def first_packet_ack(packets) -> float:
    """Marqueur first_pkt_ack : 1 si le flux commence par un paquet TCP qui porte ACK.

    Un flux se termine sur son premier FIN : les paquets suivants ouvrent un nouveau flux,
    dans l'autre sens quand c'est le serveur qui répond. Sous charge, la capture perd aussi
    des SYN, et un flux commence alors par le SYN-ACK du serveur. Ces restes de connexions
    vont du port du service vers les ports éphémères du client : pendant une inondation
    HTTP, R3 voyait le serveur web contacter des centaines de ports (bug n° 24). Une vraie
    tentative de connexion commence par un SYN sans ACK.
    """
    if not packets:
        return 0.0
    first = packets[0][0]
    return 1.0 if "TCP" in first and "A" in str(first["TCP"].flags) else 0.0


def patch_java_features() -> None:
    """Flow.get_data renvoie les features calculées comme CICFlowMeter Java (cic_java.py)."""
    import cicflowmeter.flow as flow_module
    from cic_java import java_features
    from cicflowmeter.features.context import PacketDirection

    original = flow_module.Flow.get_data
    if getattr(original, "java_aligned", False):
        return

    def get_data(self) -> dict:
        data = original(self)
        data.update(java_features([packet_info(p, d == PacketDirection.FORWARD) for p, d in self.packets]))
        data["first_pkt_ack"] = first_packet_ack(self.packets)
        return data

    get_data.java_aligned = True
    flow_module.Flow.get_data = get_data


def patch_flow_session() -> None:
    """Rend cicflowmeter 0.1.9 utilisable en temps réel.

    Tel quel, il n'écrit un flux qu'après 240 s d'inactivité (EXPIRED_UPDATE) et
    seulement quand un paquet déclenche le ramasse-miettes (tous les 1 000 paquets
    ou sur un FIN) : le flux réseau arrivait au mieux 4 minutes après l'attaque.
    Ici : un flux est exporté après FLOW_IDLE_S d'inactivité ou FLOW_ACTIVE_S de
    durée, et un fil d'exécution déclenche le ramasse-miettes chaque seconde.
    """
    import cicflowmeter.flow_session as fs
    from cicflowmeter.features.context import PacketDirection, get_packet_flow_key

    patch_java_features()
    lock = threading.RLock()
    sessions: list = []
    fs.EXPIRED_UPDATE = IDLE_S  # au-delà, un paquet ouvre un nouveau flux

    original_init = fs.FlowSession.__init__
    original_receive = fs.FlowSession.on_packet_received

    def init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        sessions.append(self)

    def export(self, key) -> None:
        flow = self.flows.pop(key)
        try:
            self.output_writer.write(flow.get_data())
        except Exception as exc:  # noqa: BLE001 - un flux dégénéré ne doit pas arrêter la capture
            print(f"flux ignoré : {exc}", flush=True)

    def close_on_fin(self, packet) -> None:
        """CICFlowMeter Java termine un flux TCP existant sur le paquet FIN (inclus)."""
        for direction in (PacketDirection.FORWARD, PacketDirection.REVERSE):
            try:
                key = (get_packet_flow_key(packet, direction), 0)
            except Exception:  # noqa: BLE001 - paquet sans ports
                return
            flow = self.flows.get(key)
            if flow is not None and len(flow.packets) >= 2 and flow.packets[-1][0] is packet:
                export(self, key)
                return

    def receive(self, packet):
        with lock:
            result = original_receive(self, packet)
            if "TCP" in packet and "F" in str(packet["TCP"].flags):
                close_on_fin(self, packet)
            return result

    def garbage_collect(self, latest_time) -> None:
        with lock:
            for key in list(self.flows):
                flow = self.flows.get(key)
                if flow is None:
                    continue
                if (latest_time is not None and float(latest_time) - float(flow.latest_timestamp) < IDLE_S
                        and float(flow.duration) < ACTIVE_S):
                    continue
                export(self, key)

    fs.FlowSession.__init__ = init
    fs.FlowSession.on_packet_received = receive
    fs.FlowSession.garbage_collect = garbage_collect

    from scapy.sessions import DefaultSession
    if not hasattr(DefaultSession, "on_packet_received"):
        # scapy >= 2.5.1 : le sniffer appelle process() ; sans ce pont, la capture
        # tourne sans jamais voir un paquet.
        def process(self, packet):
            self.on_packet_received(packet)
            return None

        fs.FlowSession.process = process

    def tick() -> None:
        last_report = time.time()
        while True:
            time.sleep(1)
            now = time.time()
            for session in list(sessions):
                session.garbage_collect(now)
            if now - last_report >= 60:
                last_report = now
                for session in sessions:
                    print(f"paquets vus : {session.packets_count}, flux ouverts : {len(session.flows)}", flush=True)

    threading.Thread(target=tick, daemon=True).start()


def run_cicflowmeter() -> None:
    import cicflowmeter.writer as writer

    original = writer.CSVWriter.write

    def write_and_flush(self, data: dict) -> None:
        original(self, data)
        self.file.flush()

    writer.CSVWriter.write = write_and_flush
    patch_flow_session()

    from cicflowmeter.sniffer import main

    sys.argv = ["cicflowmeter", "-i", IFACE, "-c", CSV_PATH]
    main()


def main() -> int:
    os.makedirs(OUT_DIR, exist_ok=True)
    if os.path.exists(CSV_PATH):
        os.remove(CSV_PATH)  # repartir d'un en-tête propre
    threading.Thread(target=follow_csv, daemon=True).start()
    print(f"capture sur {IFACE} -> {JSONL_PATH}", flush=True)
    run_cicflowmeter()
    return 0


if __name__ == "__main__":
    sys.exit(main())
