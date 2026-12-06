"""Features de flux calculées comme le CICFlowMeter Java qui a produit CIC-IDS2017.

Les modèles sont entraînés sur CIC-IDS2017, dont les features viennent de CICFlowMeter
(Java, 2017). Le labo capture avec cicflowmeter 0.1.9 (Python), qui ne les calcule pas
de la même façon. Sans correction, le trafic du labo n'a pas la même « unité » que les
données d'entraînement : le classifieur classait les 114 flux d'un scan nmap en Normal.

Écarts vérifiés dans le code de cicflowmeter 0.1.9 et dans les données de CIC-IDS2017
(rapport de tests, 9.9, bug n° 21) :

| Feature | CICFlowMeter Java (CIC-IDS2017) | cicflowmeter 0.1.9 |
|---|---|---|
| tailles de paquet | charge utile L4, bourrage Ethernet compris : une trame de moins de 60 octets est complétée sur le fil (6 octets pour un RST) | trame entière, en-têtes compris |
| en-têtes (fwd/bwd_header_len, fwd_seg_size_min) | en-tête TCP avec options, 8 pour UDP | en-tête IP (20) |
| écart-type, variance | d'échantillon (n - 1) | de population (n) |
| pkt_len_*, pkt_size_avg | premier paquet compté deux fois | une fois |
| IAT d'un flux de 2 paquets | l'unique intervalle | 0 (2 intervalles exigés) |
| fwd_act_data_pkts | paquets aller avec données, hors premier paquet | tous |
| down_up_ratio | division entière | division réelle |
| active / idle | seuil d'activité de 5 s | 5 ms, appliqué à des écarts (bug) |
| paquets > MTU | impossibles (port miroir) | trames TSO/GRO jusqu'à 64 Ko |

Ce module recalcule toutes les features utilisées par les modèles à partir de la liste
des paquets du flux. Il ne dépend que de la bibliothèque standard, pour être testé hors
du conteneur de capture (tests/test_cic_java.py).
"""
from __future__ import annotations

import math
from typing import Iterable, NamedTuple, Sequence

ETH_HEADER = 14
ETH_MIN_FRAME = 60                # trame Ethernet minimale, sans FCS
MTU = 1500                        # paquets IP au plus sur le fil de CIC-IDS2017
ACTIVITY_TIMEOUT_US = 5_000_000   # seuil actif / inactif de CICFlowMeter (5 s)


class Pkt(NamedTuple):
    """Ce qu'il faut savoir d'un paquet pour calculer les features."""

    time: float      # secondes
    forward: bool    # même sens que le premier paquet du flux
    ip_len: int      # longueur totale IP, en-tête IP compris
    ip_header: int   # en-tête IP (ihl * 4)
    l4_header: int   # en-tête TCP avec options ; 8 pour UDP ; 0 sinon


def on_wire(packets: Iterable[Pkt], mtu: int = MTU) -> list[Pkt]:
    """Redécoupe les paquets agrégés par la carte (TSO/GSO/GRO) en paquets du fil.

    Sur le port miroir de CIC-IDS2017, aucun paquet ne dépasse le MTU. Dans un conteneur,
    la capture voit des « super-paquets » de plusieurs dizaines de Ko : on les remplace par
    les segments qu'ils représentent (même horodatage).
    """
    out: list[Pkt] = []
    for p in packets:
        mss = mtu - p.ip_header - p.l4_header
        payload = p.ip_len - p.ip_header - p.l4_header
        if p.ip_len <= mtu or mss <= 0 or payload <= mss:
            out.append(p)
            continue
        while payload > 0:
            seg = min(payload, mss)
            out.append(p._replace(ip_len=p.ip_header + p.l4_header + seg))
            payload -= seg
    return out


def payload_bytes(p: Pkt) -> int:
    """Charge utile comptée par CICFlowMeter Java : tout ce qui suit l'en-tête L4 dans la
    trame, bourrage Ethernet compris."""
    frame = max(ETH_HEADER + p.ip_len, ETH_MIN_FRAME)
    return max(frame - ETH_HEADER - p.ip_header - p.l4_header, 0)


class Stats:
    """Équivalent de SummaryStatistics (Apache Commons) : écart-type d'échantillon, 0 si vide."""

    def __init__(self, values: Iterable[float] = ()):
        self.values = [float(v) for v in values]

    @property
    def n(self) -> int:
        return len(self.values)

    @property
    def total(self) -> float:
        return float(sum(self.values))

    @property
    def mean(self) -> float:
        return self.total / self.n if self.values else 0.0

    @property
    def var(self) -> float:
        if self.n < 2:
            return 0.0
        m = self.mean
        return sum((v - m) ** 2 for v in self.values) / (self.n - 1)

    @property
    def std(self) -> float:
        return math.sqrt(self.var)

    @property
    def max(self) -> float:
        return max(self.values) if self.values else 0.0

    @property
    def min(self) -> float:
        return min(self.values) if self.values else 0.0


def _iat(times: Sequence[float]) -> Stats:
    return Stats(1e6 * (b - a) for a, b in zip(times, times[1:]))


def _active_idle(times_us: Sequence[float]) -> tuple[Stats, Stats]:
    """BasicFlow.updateActiveIdleTime, appelé pour chaque paquet après le premier.

    Pas d'ajout en fin de flux : dans CIC-IDS2017, tous les flux de moins de 5 s ont
    active = idle = 0.
    """
    active, idle = [], []
    if times_us:
        start = end = times_us[0]
        for t in times_us[1:]:
            if t - end > ACTIVITY_TIMEOUT_US:
                if end - start > 0:
                    active.append(end - start)
                idle.append(t - end)
                start = end = t
            else:
                end = t
    return Stats(active), Stats(idle)


def java_features(packets: Sequence[Pkt]) -> dict[str, float]:
    """Features d'un flux selon les conventions de CICFlowMeter Java (voir l'en-tête).

    Les drapeaux TCP et les fenêtres initiales ne sont pas recalculés : leurs valeurs dans
    CIC-IDS2017 ne sont pas reproductibles et les modèles ne s'en servent pas.
    """
    pkts = on_wire(sorted(packets, key=lambda p: p.time))
    if not pkts:
        return {}
    fwd = [p for p in pkts if p.forward]
    bwd = [p for p in pkts if not p.forward]
    fwd_len = Stats(payload_bytes(p) for p in fwd)
    bwd_len = Stats(payload_bytes(p) for p in bwd)
    # Statistiques « tous paquets » : CICFlowMeter y compte deux fois le premier paquet
    all_len = Stats([payload_bytes(pkts[0])] + [payload_bytes(p) for p in pkts])
    duration_us = 1e6 * (pkts[-1].time - pkts[0].time)
    seconds = duration_us / 1e6
    flow_iat = _iat([p.time for p in pkts])
    fwd_iat = _iat([p.time for p in fwd])
    bwd_iat = _iat([p.time for p in bwd])
    active, idle = _active_idle([1e6 * p.time for p in pkts])

    def rate(x: float) -> float:
        # durée nulle : débit infini pour CICFlowMeter (ces flux sont retirés du jeu)
        return x / seconds if seconds > 0 else 0.0

    features = {
        "flow_duration": duration_us,
        "tot_fwd_pkts": float(len(fwd)),
        "tot_bwd_pkts": float(len(bwd)),
        "totlen_fwd_pkts": fwd_len.total,
        "totlen_bwd_pkts": bwd_len.total,
        "fwd_pkt_len_max": fwd_len.max,
        "fwd_pkt_len_min": fwd_len.min,
        "fwd_pkt_len_mean": fwd_len.mean,
        "fwd_pkt_len_std": fwd_len.std,
        "bwd_pkt_len_max": bwd_len.max,
        "bwd_pkt_len_min": bwd_len.min,
        "bwd_pkt_len_mean": bwd_len.mean,
        "bwd_pkt_len_std": bwd_len.std,
        "flow_byts_s": rate(fwd_len.total + bwd_len.total),
        "flow_pkts_s": rate(len(pkts)),
        "fwd_pkts_s": rate(len(fwd)),
        "bwd_pkts_s": rate(len(bwd)),
        "flow_iat_mean": flow_iat.mean,
        "flow_iat_std": flow_iat.std,
        "flow_iat_max": flow_iat.max,
        "flow_iat_min": flow_iat.min,
        "fwd_iat_tot": fwd_iat.total,
        "fwd_iat_mean": fwd_iat.mean,
        "fwd_iat_std": fwd_iat.std,
        "fwd_iat_max": fwd_iat.max,
        "fwd_iat_min": fwd_iat.min,
        "bwd_iat_tot": bwd_iat.total,
        "bwd_iat_mean": bwd_iat.mean,
        "bwd_iat_std": bwd_iat.std,
        "bwd_iat_max": bwd_iat.max,
        "bwd_iat_min": bwd_iat.min,
        "fwd_header_len": float(sum(p.l4_header for p in fwd)),
        "bwd_header_len": float(sum(p.l4_header for p in bwd)),
        "fwd_seg_size_min": float(min((p.l4_header for p in fwd), default=0)),
        "pkt_len_min": all_len.min,
        "pkt_len_max": all_len.max,
        "pkt_len_mean": all_len.mean,
        "pkt_len_std": all_len.std,
        "pkt_len_var": all_len.var,
        # somme qui compte deux fois le premier paquet, divisée par le vrai nombre de paquets
        "pkt_size_avg": all_len.total / len(pkts),
        "fwd_act_data_pkts": float(sum(payload_bytes(p) >= 1 for p in fwd[1:])),
        "down_up_ratio": float(len(bwd) // len(fwd)) if fwd else 0.0,
        "active_mean": active.mean,
        "active_std": active.std,
        "active_max": active.max,
        "active_min": active.min,
        "idle_mean": idle.mean,
        "idle_std": idle.std,
        "idle_max": idle.max,
        "idle_min": idle.min,
    }
    return features
