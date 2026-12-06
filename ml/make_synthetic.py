"""Jeu synthétique au format CIC-IDS2017 (TrafficLabelling), pour tester la chaîne
ETL -> entraînement -> ONNX -> Flink avant d'avoir téléchargé le vrai dataset.

    python ml/make_synthetic.py
    python ml/prepare_dataset.py --raw-dir data/raw/synthetic

Les métriques obtenues sur ce jeu n'ont AUCUNE valeur : seules comptent celles
du vrai CIC-IDS2017.
"""
from __future__ import annotations

import argparse
import sys

import numpy as np
import pandas as pd

from common_ml import DATA, SEED
from cyberstream_common.features import CIC2017_COLUMNS

# label brut -> (multiplicateurs sur quelques features, IP source, port destination)
PROFILES = {
    "BENIGN": ({}, None, None),
    "DoS Hulk": ({"flow_pkts_s": 40, "fwd_pkt_len_mean": 3, "flow_iat_mean": 0.05}, "172.16.0.1", 80),
    "DDoS": ({"flow_pkts_s": 80, "tot_fwd_pkts": 0.3, "flow_iat_mean": 0.02}, "172.16.0.1", 80),
    "PortScan": ({"flow_duration": 0.001, "tot_fwd_pkts": 0.1, "syn_flag_cnt": 20}, "172.16.0.1", None),
    "SSH-Patator": ({"flow_duration": 3, "fwd_pkt_len_mean": 0.6, "psh_flag_cnt": 8}, "172.16.0.1", 22),
    "Web Attack \x96 XSS": ({"totlen_fwd_pkts": 12, "fwd_pkt_len_max": 6}, "172.16.0.1", 80),
    "Bot": ({"flow_iat_std": 15, "idle_mean": 25, "bwd_pkt_len_mean": 0.2}, "192.168.10.15", 8080),
    "Infiltration": ({}, "192.168.10.8", 444),  # doit être écarté par l'ETL
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--normal", type=int, default=6000)
    parser.add_argument("--attack", type=int, default=900)
    args = parser.parse_args()
    rng = np.random.default_rng(SEED)
    canon = list(CIC2017_COLUMNS)

    frames = []
    for label, (boost, src, dport) in PROFILES.items():
        n = args.normal if label == "BENIGN" else (12 if label == "Infiltration" else args.attack)
        base = rng.lognormal(mean=3.0, sigma=1.0, size=(n, len(canon)))
        for name, factor in boost.items():
            base[:, canon.index(name)] *= factor
        df = pd.DataFrame(base, columns=[CIC2017_COLUMNS[c] for c in canon])
        df.insert(0, "Flow ID", [f"flow-{label[:3]}-{i}" for i in range(n)])
        df.insert(1, "Source IP", src or [f"192.168.10.{x}" for x in rng.integers(2, 60, n)])
        df.insert(2, "Source Port", rng.integers(1024, 65535, n))
        df.insert(3, "Destination IP", "192.168.10.50")
        df.insert(4, "Destination Port", dport if dport else rng.integers(1, 10000, n))
        df.insert(5, "Protocol", 6)
        df.insert(6, "Timestamp", "7/7/2017 3:30")
        df["Label"] = label
        frames.append(df)

    out = pd.concat(frames, ignore_index=True).sample(frac=1.0, random_state=SEED)
    out.iloc[:5, out.columns.get_loc("Flow Bytes/s")] = np.inf    # valeurs à nettoyer
    out.iloc[5:8, out.columns.get_loc("Flow Packets/s")] = np.nan
    out.columns = [" " + c if i % 3 == 0 else c for i, c in enumerate(out.columns)]  # espaces parasites

    path = DATA / "raw" / "synthetic" / "synthetic.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(path, index=False, encoding="latin-1")
    print(f"{len(out):,} lignes écrites dans {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
