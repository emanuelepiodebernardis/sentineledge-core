"""
SentinelEdge — Feature Parity Harness
=====================================

"Feature parity" is not something you *assert*, it is something you *measure*.
This module produces the number that belongs at the top of the README next to
the 99.95% LUT-agreement figure:

    "Train/serve flow-feature parity: X% of flows produce an identical model
     decision whether their features come from Zeek (offline, training) or from
     the live FlowBuilder (online, serving)."

How it works
------------
1. Take a PCAP and the Zeek ``conn.log`` produced from that *same* PCAP. Zeek is
   the reference flow aggregator that the TON_IoT training CSV was built with,
   so its (orig_bytes, resp_bytes, orig_pkts, resp_pkts, duration, proto) per
   flow is ground truth.
2. Run the PCAP through :class:`FlowBuilder` to get the online raw records.
3. Align the two flow sets on the canonical 5-tuple key.
4. Report, per raw field, the relative error distribution; and, after lifting
   both to the unified 10-feature space, the fraction of flows on which a given
   model makes the *same* binary decision. That last fraction is the headline.

The module ships with a self-contained synthetic check (:func:`synthetic_parity`)
so CI can verify the *mechanics* without Zeek or a capture. The real run is
:func:`parity_against_zeek`, used by ``scripts/run_parity.py``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from ..feature_engine import UNIFIED_NUMERIC_FEATURES, build_unified_features_ton
from .builder import FlowBuilder, FlowBuilderConfig, PacketMeta, _proto_name


# --------------------------------------------------------------------------- #
# Report container                                                            #
# --------------------------------------------------------------------------- #

@dataclass
class ParityReport:
    n_zeek_flows: int
    n_builder_flows: int
    n_matched: int
    per_field_rel_error: Dict[str, float]   # mean abs relative error per raw field
    decision_agreement: Optional[float]     # fraction with identical model decision
    feature_max_abs_diff: Dict[str, float]  # per unified feature, max |Δ|

    @property
    def flow_match_rate(self) -> float:
        denom = max(self.n_zeek_flows, 1)
        return self.n_matched / denom

    def summary(self) -> str:
        lines = [
            "Feature-parity report",
            "---------------------",
            f"Zeek flows           : {self.n_zeek_flows}",
            f"Builder flows        : {self.n_builder_flows}",
            f"Matched on 5-tuple   : {self.n_matched} "
            f"({100 * self.flow_match_rate:.2f}% of Zeek)",
        ]
        if self.decision_agreement is not None:
            lines.append(
                f"Model decision agree : {100 * self.decision_agreement:.2f}%"
            )
        lines.append("Per-raw-field mean |rel err|:")
        for k, v in self.per_field_rel_error.items():
            lines.append(f"    {k:<12} {v:.4f}")
        lines.append("Per-unified-feature max |Δ|:")
        for k, v in self.feature_max_abs_diff.items():
            lines.append(f"    {k:<18} {v:.4e}")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Zeek conn.log parsing                                                       #
# --------------------------------------------------------------------------- #

# Zeek conn.log canonical column order for the fields we need.
_ZEEK_FIELDS = (
    "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
    "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
)


def parse_zeek_conn_log(path: str) -> pd.DataFrame:
    """Parse a TSV Zeek ``conn.log`` into raw flow records.

    Returns a DataFrame with the six raw fields, the 5-tuple endpoints, and the
    canonical ``flow_key`` used for exact alignment with the builder output.
    Missing numeric values in Zeek are encoded as ``-``; we map them to 0,
    mirroring the thesis ``_safe_series`` default behaviour.
    """
    header: List[str] = []
    rows: List[Dict[str, object]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#fields"):
                header = line.rstrip("\n").split("\t")[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if not header:
                continue
            cells = line.rstrip("\n").split("\t")
            rec = dict(zip(header, cells))
            raw = _zeek_row_to_raw(rec)
            raw["flow_key"] = _zeek_key(raw)
            rows.append(raw)
    return pd.DataFrame(rows)


def _num(x: str, default: float = 0.0) -> float:
    if x in ("-", "", None):
        return default
    try:
        return float(x)
    except ValueError:
        return default


def _zeek_row_to_raw(rec: Dict[str, str]) -> Dict[str, object]:
    proto = (rec.get("proto", "other") or "other").lower()
    return {
        "orig_h": rec.get("id.orig_h", ""),
        "orig_p": int(_num(rec.get("id.orig_p", "0"))),
        "resp_h": rec.get("id.resp_h", ""),
        "resp_p": int(_num(rec.get("id.resp_p", "0"))),
        "proto": proto if proto in ("tcp", "udp", "icmp") else "other",
        "src_bytes": int(_num(rec.get("orig_bytes", "0"))),
        "dst_bytes": int(_num(rec.get("resp_bytes", "0"))),
        "src_pkts": int(_num(rec.get("orig_pkts", "0"))),
        "dst_pkts": int(_num(rec.get("resp_pkts", "0"))),
        "duration": _num(rec.get("duration", "0")),
    }


# --------------------------------------------------------------------------- #
# Alignment                                                                   #
# --------------------------------------------------------------------------- #

_PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1, "other": 0}


def _zeek_key(rec) -> Tuple:
    a = (rec["orig_h"], rec["orig_p"])
    b = (rec["resp_h"], rec["resp_p"])
    lo, hi = (a, b) if a <= b else (b, a)
    return (_PROTO_NUM.get(rec["proto"], 0), lo[0], lo[1], hi[0], hi[1])


def _builder_key(rec) -> Tuple:
    # builder records carry no endpoints; we re-key by re-deriving from raw.
    # For alignment we instead match on the raw fields' provenance, so the
    # caller must pass builder records that retain endpoint info. See
    # parity_against_zeek which keeps a parallel key list.
    raise NotImplementedError  # not used directly; see parity_against_zeek


# --------------------------------------------------------------------------- #
# Real parity run                                                             #
# --------------------------------------------------------------------------- #

def parity_against_zeek(
    pcap_path: str,
    conn_log_path: str,
    config: Optional[FlowBuilderConfig] = None,
    decision_fn: Optional[Callable[[pd.DataFrame], np.ndarray]] = None,
) -> ParityReport:
    """Measure flow + feature + decision parity for one PCAP/conn.log pair.

    ``decision_fn`` maps a unified-feature DataFrame to a binary decision array;
    pass e.g. ``DetectionRegistry.load(...).decision`` to get the headline
    decision-agreement number. If omitted, only structural parity is reported.
    """
    from .builder import iter_pcap  # local import keeps scapy optional

    cfg = config or FlowBuilderConfig()

    # Online: build flows. Each emitted record carries its canonical flow_key
    # (see Flow.to_raw_record), so alignment against Zeek is exact and
    # order-independent — no parallel bookkeeping needed.
    builder = FlowBuilder(cfg)
    online_records: List[Dict[str, object]] = []
    for pkt in iter_pcap(pcap_path, cfg.byte_accounting):
        online_records.extend(builder.add(pkt))
    online_records.extend(builder.flush())

    zeek = parse_zeek_conn_log(conn_log_path)
    return _compare(zeek, pd.DataFrame(online_records), decision_fn)


def _report_from_aligned(zeek_m: pd.DataFrame, online_m: pd.DataFrame,
                         n_zeek: int, n_builder: int, n_matched: int,
                         decision_fn) -> ParityReport:
    """Build a ParityReport from two row-aligned frames (same order, same flows)."""
    raw_fields = ["src_bytes", "dst_bytes", "src_pkts", "dst_pkts", "duration"]
    per_field: Dict[str, float] = {}
    for f in raw_fields:
        zf = zeek_m[f].to_numpy(dtype=float)
        of = online_m[f].to_numpy(dtype=float)
        denom = np.where(np.abs(zf) < 1e-9, 1.0, np.abs(zf))
        per_field[f] = float(np.mean(np.abs(of - zf) / denom)) if n_matched else float("nan")

    feat_diff: Dict[str, float] = {}
    decision_agreement = None
    if n_matched:
        zfeat = build_unified_features_ton(zeek_m)
        ofeat = build_unified_features_ton(online_m)
        for col in UNIFIED_NUMERIC_FEATURES:
            feat_diff[col] = float(np.max(np.abs(
                zfeat[col].to_numpy() - ofeat[col].to_numpy())))
        if decision_fn is not None:
            dz = np.asarray(decision_fn(zfeat)).ravel()
            do = np.asarray(decision_fn(ofeat)).ravel()
            decision_agreement = float(np.mean(dz == do))

    return ParityReport(
        n_zeek_flows=n_zeek,
        n_builder_flows=n_builder,
        n_matched=n_matched,
        per_field_rel_error=per_field,
        decision_agreement=decision_agreement,
        feature_max_abs_diff=feat_diff,
    )


def _compare(zeek: pd.DataFrame, online: pd.DataFrame,
             decision_fn) -> ParityReport:
    """Align Zeek and builder flows, then report parity.

    Primary path: an exact, order-independent inner join on the canonical
    5-tuple ``flow_key`` (present on both frames once the builder and the Zeek
    parser attach it). Fallback: the portable sorted-raw-tuple alignment, used
    only when a frame lacks ``flow_key`` (e.g. an external caller's data).
    """
    raw_fields = ["src_bytes", "dst_bytes", "src_pkts", "dst_pkts", "duration"]
    keep = raw_fields + ["proto"]

    if "flow_key" in zeek.columns and "flow_key" in online.columns and len(zeek) and len(online):
        zk = zeek.copy()
        ok = online.copy()
        zk["_k"] = zk["flow_key"].astype(str)
        ok["_k"] = ok["flow_key"].astype(str)
        # distinct flows => distinct keys; guard against accidental dupes
        zk = zk.drop_duplicates("_k")
        ok = ok.drop_duplicates("_k")
        merged = zk.merge(ok, on="_k", suffixes=("_z", "_o"), how="inner")
        n = len(merged)
        zeek_m = merged[[f"{c}_z" for c in keep]].rename(columns=lambda c: c[:-2]).reset_index(drop=True)
        online_m = merged[[f"{c}_o" for c in keep]].rename(columns=lambda c: c[:-2]).reset_index(drop=True)
        return _report_from_aligned(zeek_m, online_m, len(zeek), len(online), n, decision_fn)

    # -- fallback: sorted-tuple alignment (endpoint-free) -- #
    def _canon(df):
        d = df[keep].copy()
        d["proto"] = d["proto"].astype(str)
        return d.sort_values(keep).reset_index(drop=True)

    z = _canon(zeek)
    o = _canon(online)
    n = min(len(z), len(o))
    return _report_from_aligned(z.head(n), o.head(n), len(zeek), len(online), n, decision_fn)


# --------------------------------------------------------------------------- #
# Synthetic self-test (no Zeek, no PCAP) — runs in CI                          #
# --------------------------------------------------------------------------- #

def synthetic_parity(seed: int = 0, n_flows: int = 500) -> ParityReport:
    """Generate packets, aggregate them two independent ways, and compare.

    Ground truth here is a *second, independent* flow aggregator
    (:func:`_reference_aggregate`) — deliberately simpler than
    :class:`FlowBuilder`. Two independent implementations agreeing to the bit is
    a far stronger parity guarantee than comparing against hand-written numbers.
    Deterministic, no external data, so it guards the state machine in CI.
    """
    rng = np.random.RandomState(seed)
    packets: List[PacketMeta] = []
    ts = 1_000_000.0

    for _ in range(n_flows):
        proto = int(rng.choice([6, 17, 1]))
        orig_ip = f"10.0.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        resp_ip = f"10.1.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        op = int(rng.randint(1024, 65535))
        rp = int(rng.choice([80, 443, 22, 53, 8080]))
        n_op = int(rng.randint(1, 20))          # originator always sends >=1
        n_rp = int(rng.randint(0, 20))          # responder may be silent
        dur = float(rng.rand() * 5.0)

        t0 = ts
        # bytes are an emergent property of the packets we actually emit
        for j in range(n_op):
            packets.append(PacketMeta(
                ts=t0 + (dur * j / max(n_op - 1, 1)) if n_op > 1 else t0,
                proto=proto, src_ip=orig_ip, dst_ip=resp_ip,
                src_port=op, dst_port=rp, n_bytes=int(rng.randint(0, 1500))))
        for j in range(n_rp):
            packets.append(PacketMeta(
                ts=t0 + (dur * j / max(n_rp - 1, 1)) if n_rp > 1 else t0,
                proto=proto, src_ip=resp_ip, dst_ip=orig_ip,
                src_port=rp, dst_port=op, n_bytes=int(rng.randint(0, 1500))))
        ts = t0 + dur + 600.0  # gap >> idle_timeout so flows never merge

    packets.sort(key=lambda p: p.ts)

    truth = _reference_aggregate(packets)
    builder = FlowBuilder(FlowBuilderConfig(idle_timeout=60.0))
    online: List[Dict[str, object]] = []
    for p in packets:
        online.extend(builder.add(p))
    online.extend(builder.flush())

    return _compare(pd.DataFrame(truth), pd.DataFrame(online), None)


def _reference_aggregate(packets: List[PacketMeta]) -> List[Dict[str, object]]:
    """A deliberately simple, independent flow aggregator used as ground truth.

    No TCP teardown logic, no GC: just group by canonical key + originator and
    sum. Because the synthetic generator separates flows by a gap far larger
    than any timeout, this simple grouping and the stateful FlowBuilder must
    agree exactly on every raw field.
    """
    from .builder import canonical_key
    flows: Dict = {}
    for p in packets:
        key, _ = canonical_key(p)
        if key not in flows:
            flows[key] = {
                "key": key,
                "orig_ip": p.src_ip, "orig_port": p.src_port, "proto": p.proto,
                "ob": 0, "op": 0, "rb": 0, "rp": 0,
                "first": p.ts, "last": p.ts,
            }
        f = flows[key]
        f["first"] = min(f["first"], p.ts)
        f["last"] = max(f["last"], p.ts)
        if p.src_ip == f["orig_ip"] and p.src_port == f["orig_port"]:
            f["ob"] += p.n_bytes
            f["op"] += 1
        else:
            f["rb"] += p.n_bytes
            f["rp"] += 1
    out = []
    for f in flows.values():
        out.append({
            "src_bytes": f["ob"], "dst_bytes": f["rb"],
            "src_pkts": f["op"], "dst_pkts": f["rp"],
            "duration": max(0.0, f["last"] - f["first"]),
            "proto": _proto_name(f["proto"]),
            "flow_key": f["key"],
        })
    return out
