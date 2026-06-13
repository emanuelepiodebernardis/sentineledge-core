#!/usr/bin/env python3
"""
SentinelEdge — sample capture generator
======================================

Writes a small but REAL ``sample.pcap`` (actual packets on disk) plus a matching
Zeek-format ``sample_conn.log``, so you can verify the whole real-traffic parity
path — ``iter_pcap`` (scapy) + Zeek conn.log parsing + exact 5-tuple alignment —
in your own environment *before* doing a live capture. If this runs clean on
your machine, a live capture will feed the exact same code path.

    python scripts/make_sample_capture.py
    python scripts/run_parity.py --pcap attack_lab/sample.pcap \
        --conn-log attack_lab/sample_conn.log \
        --detector lightgbm --model data/binary_lightgbm.joblib

Requires scapy (``pip install scapy``). The scenario mimics a PC scanning and
talking to one device (e.g. your phone): a rejected SYN scan, an HTTP-like
exchange with payload both ways, and a UDP DNS-like query/response.
"""

from __future__ import annotations

import sys
from pathlib import Path


PC = "192.168.1.10"
DEV = "192.168.1.42"


def build_pcap(path: str) -> None:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.utils import wrpcap

    t = [1000.0]

    def at(layer):
        layer.time = t[0]
        return layer

    pkts = []
    # Flow 1: SYN scan to a closed port -> RST (0 payload both ways)
    pkts.append(at(IP(src=PC, dst=DEV) / TCP(sport=44001, dport=80, flags="S"))); t[0] += 0.001
    pkts.append(at(IP(src=DEV, dst=PC) / TCP(sport=80, dport=44001, flags="RA"))); t[0] += 0.5

    # Flow 2: HTTP-like exchange with payload both ways + clean teardown
    pkts.append(at(IP(src=PC, dst=DEV) / TCP(sport=44002, dport=8080, flags="S"))); t[0] += 0.01
    pkts.append(at(IP(src=DEV, dst=PC) / TCP(sport=8080, dport=44002, flags="SA"))); t[0] += 0.01
    pkts.append(at(IP(src=PC, dst=DEV) / TCP(sport=44002, dport=8080, flags="PA") / ("GET / HTTP/1.1\r\n\r\n"))); t[0] += 0.02
    pkts.append(at(IP(src=DEV, dst=PC) / TCP(sport=8080, dport=44002, flags="PA") / ("X" * 500))); t[0] += 0.02
    pkts.append(at(IP(src=PC, dst=DEV) / TCP(sport=44002, dport=8080, flags="FA"))); t[0] += 0.01
    pkts.append(at(IP(src=DEV, dst=PC) / TCP(sport=8080, dport=44002, flags="FA"))); t[0] += 0.5

    # Flow 3: UDP DNS-like query/response
    pkts.append(at(IP(src=PC, dst=DEV) / UDP(sport=53000, dport=53) / ("Q" * 40))); t[0] += 0.005
    pkts.append(at(IP(src=DEV, dst=PC) / UDP(sport=53, dport=53000) / ("R" * 120))); t[0] += 0.005

    wrpcap(path, pkts)


# conn.log rows must match the flows above (orig/resp bytes = L4 payload).
_CONN_ROWS = [
    ("1000.0", "C1", PC, "44001", DEV, "80", "tcp", "-", "0.001", "0", "0", "REJ", "0", "Sr", "1", "40", "1", "40"),
    ("1000.5", "C2", PC, "44002", DEV, "8080", "tcp", "http", "0.070", "18", "500", "SF", "0", "ShADadFf", "3", "166", "3", "648"),
    ("1000.6", "C3", PC, "53000", DEV, "53", "udp", "dns", "0.005", "40", "120", "SF", "0", "Dd", "1", "68", "1", "148"),
]


def build_conn_log(path: str) -> None:
    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        ("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
         "duration\torig_bytes\tresp_bytes\tconn_state\tmissed_bytes\thistory\t"
         "orig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes"),
    ]
    lines += ["\t".join(r) for r in _CONN_ROWS]
    Path(path).write_text("\n".join(lines) + "\n")


def main() -> int:
    try:
        import scapy  # noqa: F401
    except ImportError:
        print("error: scapy required (pip install scapy)", file=sys.stderr)
        return 2
    out = Path("attack_lab")
    out.mkdir(exist_ok=True)
    pcap = out / "sample.pcap"
    conn = out / "sample_conn.log"
    build_pcap(str(pcap))
    build_conn_log(str(conn))
    print(f"[sample] wrote {pcap} and {conn}")
    print(f"[sample] verify the real parity path with:\n"
          f"  python scripts/run_parity.py --pcap {pcap} --conn-log {conn} "
          f"--detector lightgbm --model data/binary_lightgbm.joblib")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
