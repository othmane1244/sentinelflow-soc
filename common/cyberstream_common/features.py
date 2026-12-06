"""Features réseau : noms canoniques et correspondance avec CIC-IDS2017.

Les noms canoniques sont ceux de CICFlowMeter version Python (``cicflowmeter``
sur PyPI), qui tourne dans le labo. Le dictionnaire ci-dessous traduit les
colonnes des CSV de CIC-IDS2017 (CICFlowMeter Java) vers ces noms : le modèle
s'entraîne sur le dataset et s'applique au trafic du labo avec le même vecteur.

Unités : les durées et IAT sont en microsecondes dans les deux outils.
Écartées d'office : les features « bulk » (toujours nulles dans CIC-IDS2017),
les colonnes dupliquées (``Fwd Header Length.1``) et celles que cicflowmeter
0.1.9 ne calcule pas (``Avg Fwd/Bwd Segment Size``, ``Subflow *``) : un modèle
qui s'en servirait recevrait des zéros sur le trafic du labo.
"""
from __future__ import annotations

import math
from typing import Iterable, Mapping, Optional

# canonique -> colonne CIC-IDS2017 (après suppression des espaces en tête)
CIC2017_COLUMNS: dict[str, str] = {
    "flow_duration": "Flow Duration",
    "tot_fwd_pkts": "Total Fwd Packets",
    "tot_bwd_pkts": "Total Backward Packets",
    "totlen_fwd_pkts": "Total Length of Fwd Packets",
    "totlen_bwd_pkts": "Total Length of Bwd Packets",
    "fwd_pkt_len_max": "Fwd Packet Length Max",
    "fwd_pkt_len_min": "Fwd Packet Length Min",
    "fwd_pkt_len_mean": "Fwd Packet Length Mean",
    "fwd_pkt_len_std": "Fwd Packet Length Std",
    "bwd_pkt_len_max": "Bwd Packet Length Max",
    "bwd_pkt_len_min": "Bwd Packet Length Min",
    "bwd_pkt_len_mean": "Bwd Packet Length Mean",
    "bwd_pkt_len_std": "Bwd Packet Length Std",
    "flow_byts_s": "Flow Bytes/s",
    "flow_pkts_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std",
    "flow_iat_max": "Flow IAT Max",
    "flow_iat_min": "Flow IAT Min",
    "fwd_iat_tot": "Fwd IAT Total",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max",
    "fwd_iat_min": "Fwd IAT Min",
    "bwd_iat_tot": "Bwd IAT Total",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "bwd_iat_max": "Bwd IAT Max",
    "bwd_iat_min": "Bwd IAT Min",
    "fwd_psh_flags": "Fwd PSH Flags",
    "fwd_header_len": "Fwd Header Length",
    "bwd_header_len": "Bwd Header Length",
    "fwd_pkts_s": "Fwd Packets/s",
    "bwd_pkts_s": "Bwd Packets/s",
    "pkt_len_min": "Min Packet Length",
    "pkt_len_max": "Max Packet Length",
    "pkt_len_mean": "Packet Length Mean",
    "pkt_len_std": "Packet Length Std",
    "pkt_len_var": "Packet Length Variance",
    "fin_flag_cnt": "FIN Flag Count",
    "syn_flag_cnt": "SYN Flag Count",
    "rst_flag_cnt": "RST Flag Count",
    "psh_flag_cnt": "PSH Flag Count",
    "ack_flag_cnt": "ACK Flag Count",
    "urg_flag_cnt": "URG Flag Count",
    "down_up_ratio": "Down/Up Ratio",
    "pkt_size_avg": "Average Packet Size",
    "init_fwd_win_byts": "Init_Win_bytes_forward",
    "init_bwd_win_byts": "Init_Win_bytes_backward",
    "fwd_act_data_pkts": "act_data_pkt_fwd",
    "fwd_seg_size_min": "min_seg_size_forward",
    "active_mean": "Active Mean",
    "active_std": "Active Std",
    "active_max": "Active Max",
    "active_min": "Active Min",
    "idle_mean": "Idle Mean",
    "idle_std": "Idle Std",
    "idle_max": "Idle Max",
    "idle_min": "Idle Min",
}

CANONICAL_FEATURES: list[str] = list(CIC2017_COLUMNS)

# Marqueurs calculés par le flowmeter du labo pour les règles CEP. Absents de CIC-IDS2017,
# ils ne font pas partie du modèle (ni CANONICAL_FEATURES, ni metadata.json) : le parseur
# les garde avec les features du flux, et le job ML ne les lit pas.
#   first_pkt_ack : 1 si le flux TCP commence par un paquet ACK. Ce n'est pas une ouverture
#   de connexion, mais la suite d'une connexion déjà vue (bug n° 24, règle R3).
FLOW_MARKERS: tuple[str, ...] = ("first_pkt_ack",)

# Features de CIC-IDS2017 que le labo ne peut pas reproduire : exclues du modèle par défaut
# (ml/prepare_dataset.py). Les garder, c'est apprendre un artefact du dataset, que le
# trafic réel ne présentera jamais.
NOT_REPRODUCIBLE: dict[str, str] = {
    "init_fwd_win_byts": "fenêtre TCP initiale, propre aux machines du réseau de capture (bug n° 20)",
    "init_bwd_win_byts": "fenêtre TCP initiale, propre aux machines du réseau de capture (bug n° 20)",
    # Compteurs de drapeaux du CICFlowMeter de 2017 : valeurs 0/1 sans lien avec les vrais
    # drapeaux (sonde SYN suivie d'un RST : psh = 1, syn = rst = 0), bug n° 21
    "fin_flag_cnt": "drapeaux TCP incohérents dans CIC-IDS2017 (bug n° 21)",
    "syn_flag_cnt": "drapeaux TCP incohérents dans CIC-IDS2017 (bug n° 21)",
    "rst_flag_cnt": "drapeaux TCP incohérents dans CIC-IDS2017 (bug n° 21)",
    "psh_flag_cnt": "drapeaux TCP incohérents dans CIC-IDS2017 (bug n° 21)",
    "ack_flag_cnt": "drapeaux TCP incohérents dans CIC-IDS2017 (bug n° 21)",
    "urg_flag_cnt": "drapeaux TCP incohérents dans CIC-IDS2017 (bug n° 21)",
    "fwd_psh_flags": "toujours égal à syn_flag_cnt dans CIC-IDS2017 (bug n° 21)",
}

# Colonnes de contexte des CSV « TrafficLabelling » de CIC-IDS2017
CIC2017_META = {
    "src_ip": "Source IP",
    "dst_ip": "Destination IP",
    "src_port": "Source Port",
    "dst_port": "Destination Port",
    "protocol": "Protocol",
    "timestamp": "Timestamp",
}

# Les 7 classes du cahier des charges, dans l'ordre des sorties du classifieur
CLASSES: list[str] = ["Normal", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Bot"]

_LABELS = {
    "BENIGN": "Normal",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "Bot": "Bot",
}
# Écartés : Infiltration (36 flux) et Heartbleed (11 flux) sont trop rares pour
# être appris et ne correspondent à aucune des 7 classes.
DROPPED_LABELS = ("Infiltration", "Heartbleed")


def map_label(raw: Optional[str]) -> Optional[str]:
    """Regroupe les 15 labels CIC-IDS2017 en 7 classes ; None = ligne écartée.

    Les labels « Web Attack » contiennent un caractère mal encodé selon les
    fichiers (« Web Attack � Brute Force »), d'où le test par préfixe.
    """
    if raw is None:
        return None
    label = str(raw).strip()
    if not label or label in DROPPED_LABELS:
        return None
    if label.startswith("Web Attack"):
        return "WebAttack"
    return _LABELS.get(label)


PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


def protocol_name(value) -> Optional[str]:
    if value is None:
        return None
    try:
        return PROTOCOLS.get(int(float(value)), str(int(float(value))))
    except (TypeError, ValueError):
        text = str(value).strip().upper()
        return text or None


def clean_features(values: Mapping, names: Iterable[str] = CANONICAL_FEATURES) -> dict[str, float]:
    """Ne garde que les features nommées (par défaut, les canoniques) numériques et finies."""
    out: dict[str, float] = {}
    for name in names:
        if name not in values:
            continue
        try:
            number = float(values[name])
        except (TypeError, ValueError):
            continue
        if math.isfinite(number):
            out[name] = number
    return out
