#!/usr/bin/env python3
"""Produce the feature-parity number for the README.

Two modes:
  --self-test           : independent-aggregator check, no external data (CI)
  --pcap P --conn-log L  : real parity vs a Zeek conn.log from the same PCAP
Optionally pass --detector/--model to also report decision agreement.
"""
import argparse
import sys
from sentineledge.flow_builder import synthetic_parity, parity_against_zeek


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--pcap")
    ap.add_argument("--conn-log")
    ap.add_argument("--detector")
    ap.add_argument("--model")
    a = ap.parse_args()

    if a.self_test or not a.pcap:
        rep = synthetic_parity(seed=42, n_flows=1000)
        print(rep.summary())
        ok = max(rep.per_field_rel_error.values()) < 1e-9
        print("\nSELF-TEST:", "PASS" if ok else "FAIL")
        return 0 if ok else 1

    decision_fn = None
    if a.detector and a.model:
        from sentineledge.detection import DetectionRegistry
        decision_fn = DetectionRegistry.load(a.detector, a.model).decision
    rep = parity_against_zeek(a.pcap, a.conn_log, decision_fn=decision_fn)
    print(rep.summary())
    return 0


if __name__ == "__main__":
    sys.exit(main())
