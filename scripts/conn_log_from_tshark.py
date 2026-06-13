#!/usr/bin/env python3
"""
SentinelEdge — conn.log from tshark (no Docker / no Zeek needed)
==============================================================

Zeek has no native Windows build, so the parity test normally runs Zeek inside
Docker. When Docker is unavailable, this script produces an equivalent
``conn.log`` using **tshark** (Wireshark's command-line engine, already on the
machine if Wireshark is installed).

What is independent here: tshark dissects every packet — reads the pcap,
identifies protocols, and reports each packet's L4 payload length — using
Wireshark's engine, a completely separate codebase from SentinelEdge's
FlowBuilder. This script only performs a simple per-5-tuple aggregation of
tshark's output (the same philosophy as the synthetic test's reference
aggregator). So this validates the FlowBuilder's flow construction against an
independent, industry-standard dissector. It is not Zeek-the-tool; for the
canonical Zeek number, run Zeek (Docker/WSL) when available — but the byte
semantics match (both count L4 payload), so the parity number is directly
comparable.

Usage (Windows PowerShell):
    python scripts\\conn_log_from_tshark.py --pcap attack_lab\\capture.pcap `
        --out attack_lab\\conn.log
    python scripts\\run_parity.py --pcap attack_lab\\capture.pcap `
        --conn-log attack_lab\\conn.log --detector lightgbm `
        --model data\\binary_lightgbm.joblib
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


# tshark field extraction: one row per packet, pipe-separated.
_FIELDS = [
    "frame.time_epoch", "ip.proto", "ip.src", "ip.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.len", "udp.length",
]

_DEFAULT_TSHARK = r"C:\Program Files\Wireshark\tshark.exe"


def _find_tshark(explicit: str | None) -> str:
    if explicit:
        return explicit
    on_path = shutil.which("tshark")
    if on_path:
        return on_path
    if Path(_DEFAULT_TSHARK).exists():
        return _DEFAULT_TSHARK
    raise FileNotFoundError(
        "tshark not found. Install Wireshark, or pass --tshark <path to tshark.exe>.")


def _run_tshark(tshark: str, pcap: str) -> list[str]:
    cmd = [tshark, "-r", pcap, "-T", "fields", "-E", "separator=|", "-Y", "ip"]
    for f in _FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"tshark failed:\n{out.stderr.strip()}")
    return [ln for ln in out.stdout.splitlines() if ln.strip()]


def _f(s: str, default=0.0) -> float:
    s = (s or "").strip()
    if not s:
        return default
    # tcp.len can appear as "0,0" for segments tshark groups; take the first.
    s = s.split(",")[0]
    try:
        return float(s)
    except ValueError:
        return default


def _canon(proto: int, a_ip: str, a_p: int, b_ip: str, b_p: int):
    a, b = (a_ip, a_p), (b_ip, b_p)
    lo, hi = (a, b) if a <= b else (b, a)
    return (proto, lo[0], lo[1], hi[0], hi[1])


def aggregate(lines: list[str]) -> list[dict]:
    """Aggregate tshark per-packet rows into per-flow records (orig/resp)."""
    flows: dict = {}
    for ln in lines:
        c = ln.split("|")
        if len(c) < len(_FIELDS):
            c += [""] * (len(_FIELDS) - len(c))
        ts = _f(c[0])
        proto = int(_f(c[1]))
        src_ip, dst_ip = c[2].strip(), c[3].strip()
        if not src_ip or not dst_ip:
            continue
        if proto == 6:        # TCP
            sp, dp = int(_f(c[4])), int(_f(c[5]))
            payload = _f(c[8])                       # tcp.len = TCP payload
        elif proto == 17:     # UDP
            sp, dp = int(_f(c[6])), int(_f(c[7]))
            payload = max(0.0, _f(c[9]) - 8.0)       # udp.length - 8B header
        else:                 # ICMP / other: no ports, no L4 payload counted
            sp, dp = 0, 0
            payload = 0.0

        key = _canon(proto, src_ip, sp, dst_ip, dp)
        f = flows.get(key)
        if f is None:
            f = {"key": key, "proto": proto, "orig_ip": src_ip, "orig_p": sp,
                 "resp_ip": dst_ip, "resp_p": dp,
                 "ob": 0, "op": 0, "rb": 0, "rp": 0, "first": ts, "last": ts}
            flows[key] = f
        f["first"] = min(f["first"], ts)
        f["last"] = max(f["last"], ts)
        if src_ip == f["orig_ip"] and sp == f["orig_p"]:
            f["ob"] += payload; f["op"] += 1
        else:
            f["rb"] += payload; f["rp"] += 1

    name = {6: "tcp", 17: "udp", 1: "icmp"}
    out = []
    for f in flows.values():
        out.append({
            "orig_h": f["orig_ip"], "orig_p": f["orig_p"],
            "resp_h": f["resp_ip"], "resp_p": f["resp_p"],
            "proto": name.get(f["proto"], "other"),
            "duration": max(0.0, f["last"] - f["first"]),
            "orig_bytes": int(f["ob"]), "resp_bytes": int(f["rb"]),
            "orig_pkts": f["op"], "resp_pkts": f["rp"],
        })
    return out


def write_conn_log(records: list[dict], path: str) -> None:
    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        ("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
         "service\tduration\torig_bytes\tresp_bytes\tconn_state\tmissed_bytes\t"
         "history\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes"),
    ]
    for i, r in enumerate(records):
        row = [
            f"{i}.0", f"C{i}", r["orig_h"], str(r["orig_p"]), r["resp_h"],
            str(r["resp_p"]), r["proto"], "-", f"{r['duration']:.6f}",
            str(r["orig_bytes"]), str(r["resp_bytes"]), "-", "0", "-",
            str(r["orig_pkts"]), "0", str(r["resp_pkts"]), "0",
        ]
        lines.append("\t".join(row))
    Path(path).write_text("\n".join(lines) + "\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build a Zeek-format conn.log via tshark (no Docker)")
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--out", default="attack_lab/conn.log")
    ap.add_argument("--tshark", default=None, help="path to tshark.exe if not on PATH")
    a = ap.parse_args(argv)

    try:
        tshark = _find_tshark(a.tshark)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    print(f"[tshark] dissecting {a.pcap} ...")
    lines = _run_tshark(tshark, a.pcap)
    recs = aggregate(lines)
    write_conn_log(recs, a.out)
    print(f"[tshark] wrote {a.out} with {len(recs)} flows from {len(lines)} packets")
    print(f"[tshark] now run:\n"
          f"  python scripts/run_parity.py --pcap {a.pcap} --conn-log {a.out} "
          f"--detector lightgbm --model data/binary_lightgbm.joblib")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
