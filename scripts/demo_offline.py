#!/usr/bin/env python3
"""Zero-dependency demo: synthetic packets -> full pipeline -> printed events.

Runs without a PCAP, a broker, or hardware, so anyone who clones the repo can
see the system work in one command:  python scripts/demo_offline.py --model ...
"""
import argparse
import warnings
import numpy as np
warnings.filterwarnings("ignore")
from sentineledge.flow_builder import PacketMeta
from gateway.service import Gateway, GatewayConfig


def synth_packets(n_flows=200, seed=0):
    rng = np.random.RandomState(seed)
    pkts, ts = [], 0.0
    for i in range(n_flows):
        proto = int(rng.choice([6, 17, 1]))
        attack = rng.rand() > 0.6
        npk = rng.randint(20, 200) if attack else rng.randint(1, 15)
        for j in range(int(npk)):
            pkts.append(PacketMeta(ts=ts + j * 0.001, proto=proto,
                src_ip=f"10.0.0.{i % 250}", dst_ip="10.0.0.254",
                src_port=4000 + i, dst_port=int(rng.choice([80, 443, 22])),
                n_bytes=int(rng.randint(40, 1400))))
        ts += 100.0
    pkts.sort(key=lambda p: p.ts)
    return pkts


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--detector", default="lightgbm")
    ap.add_argument("--model", required=True)
    a = ap.parse_args()
    gw = Gateway(GatewayConfig(detector_kind=a.detector, detector_path=a.model))
    gw.run_packets(synth_packets())
