"""
SentinelEdge — Flow Builder
===========================

The piece that was missing from both source repositories.

Both `iot-audit` and `IDS-KAN` consume flow features that were computed
*offline* by Zeek/Argus over a static CSV. A real IDS cannot do that: it sees
packets, not pre-aggregated flows. This module closes that gap. It maintains a
stateful table of bidirectional flows, and for each completed (or timed-out)
flow it emits the six raw fields the thesis preprocessing expects:

    src_bytes, dst_bytes, src_pkts, dst_pkts, duration, proto

Those six fields are then lifted into the canonical 10-feature unified space by
`feature_engine.build_unified_features_ton` — the *exact* function used to build
the training matrix. Parity is therefore guaranteed *by construction* for the
feature-engineering step; the only thing that can drift is the flow aggregation
itself, and that is precisely what `flow_builder.parity` measures against Zeek.

Conventions (matching Zeek's conn.log orig/resp model)
------------------------------------------------------
* A flow is keyed by the canonicalised 5-tuple
  (proto, ip_a, port_a, ip_b, port_b), where the *originator* is whichever
  endpoint sent the first observed packet of the flow.
* ``src_*`` = originator → responder direction (Zeek ``orig_*``).
* ``dst_*`` = responder → originator direction (Zeek ``resp_*``).
* ``duration`` = last_seen - first_seen, in seconds.
* ``*_bytes`` counts IP payload bytes (L4 payload + L4 header), matching Zeek's
  ``orig_bytes``/``resp_bytes`` semantics. See ``ByteAccounting`` for the knob.

The implementation is transport-agnostic over its input: it works from a live
sniff (scapy), a PCAP replay, or any iterable of :class:`PacketMeta`. That keeps
the hot path testable without root, hardware, or a capture device.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

import pandas as pd

from ..feature_engine import RAW_TON_FLOW_FIELDS, build_unified_features_ton

# --------------------------------------------------------------------------- #
# Packet abstraction                                                          #
# --------------------------------------------------------------------------- #

# Minimal protocol numbers we normalise; everything else collapses to "other"
# downstream by build_unified_features_ton's _normalize_proto.
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMP = 1

# TCP flag bits (subset we care about for flow teardown).
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04


@dataclass(frozen=True)
class PacketMeta:
    """The only packet information the flow builder needs.

    Decoupling from scapy here means the state machine can be unit-tested with
    hand-built packets and fuzzed cheaply. The scapy adapter
    (:func:`iter_pcap`, :func:`iter_live`) fills these in.
    """

    ts: float          # capture timestamp (epoch seconds)
    proto: int         # IP protocol number (6/17/1/...)
    src_ip: str
    dst_ip: str
    src_port: int      # 0 for protocols without ports (e.g. ICMP)
    dst_port: int
    n_bytes: int       # bytes attributed to this packet (see ByteAccounting)
    tcp_flags: int = 0


class ByteAccounting(enum.Enum):
    """How many bytes a packet contributes.

    Zeek's conn.log ``orig_bytes`` counts *payload* bytes (L4 and above). For
    UDP/ICMP it is the application payload; for TCP it excludes the TCP header.
    ``L4_PAYLOAD`` reproduces that. ``IP_LEN`` counts the whole IP datagram and
    is only useful when comparing against tools that do the same. Pick the one
    that matches the conn.log your training data came from — the parity test
    will tell you if you guessed wrong.
    """

    L4_PAYLOAD = "l4_payload"
    IP_LEN = "ip_len"


# --------------------------------------------------------------------------- #
# Flow key + state                                                            #
# --------------------------------------------------------------------------- #

FlowKey = Tuple[int, str, int, str, int]


def canonical_key(pkt: PacketMeta) -> Tuple[FlowKey, bool]:
    """Return a direction-independent flow key and whether *pkt* is forward.

    The endpoint that sorts first becomes endpoint ``a``; the boolean tells the
    caller whether this packet travels a→b (forward) so byte/packet counters
    land in the right bucket. The *first* packet seen for a key fixes the
    originator (see :class:`Flow`), independent of the sort order used here.
    """
    a = (pkt.src_ip, pkt.src_port)
    b = (pkt.dst_ip, pkt.dst_port)
    if a <= b:
        key: FlowKey = (pkt.proto, a[0], a[1], b[0], b[1])
        forward = True
    else:
        key = (pkt.proto, b[0], b[1], a[0], a[1])
        forward = False
    return key, forward


class FlowState(enum.Enum):
    ACTIVE = "active"
    CLOSING = "closing"   # at least one FIN seen
    CLOSED = "closed"     # RST, or both FINs seen


@dataclass
class Flow:
    key: FlowKey
    proto: int
    first_ts: float
    last_ts: float
    # Originator endpoint = sender of the first packet. orig_* / resp_* below
    # are accumulated relative to that endpoint, matching Zeek.
    orig_ip: str
    orig_port: int
    orig_bytes: int = 0
    orig_pkts: int = 0
    resp_bytes: int = 0
    resp_pkts: int = 0
    state: FlowState = FlowState.ACTIVE
    _fin_seen: int = 0     # count of distinct FIN directions observed

    def update(self, pkt: PacketMeta) -> None:
        self.last_ts = pkt.ts
        from_orig = (pkt.src_ip == self.orig_ip and pkt.src_port == self.orig_port)
        if from_orig:
            self.orig_bytes += pkt.n_bytes
            self.orig_pkts += 1
        else:
            self.resp_bytes += pkt.n_bytes
            self.resp_pkts += 1

        if self.proto == PROTO_TCP:
            if pkt.tcp_flags & TCP_RST:
                self.state = FlowState.CLOSED
            elif pkt.tcp_flags & TCP_FIN:
                self._fin_seen += 1
                self.state = (
                    FlowState.CLOSED if self._fin_seen >= 2 else FlowState.CLOSING
                )

    @property
    def duration(self) -> float:
        return max(0.0, self.last_ts - self.first_ts)

    def to_raw_record(self) -> Dict[str, object]:
        """Emit the six raw fields the thesis feature engineering consumes.

        Also carries the canonical 5-tuple (``flow_key``) and the orig/resp
        endpoints. These extra keys are ignored by ``build_unified_features_ton``
        (it reads only the named columns) but let the parity harness align
        builder flows against Zeek flows *exactly* and order-independently,
        instead of the portable sorted-tuple fallback. See docs/feature_parity.md.
        """
        # responder endpoint = the side of the key that is not the originator
        proto, a_ip, a_port, b_ip, b_port = self.key
        if (a_ip, a_port) == (self.orig_ip, self.orig_port):
            resp_ip, resp_port = b_ip, b_port
        else:
            resp_ip, resp_port = a_ip, a_port
        return {
            "src_bytes": int(self.orig_bytes),
            "dst_bytes": int(self.resp_bytes),
            "src_pkts": int(self.orig_pkts),
            "dst_pkts": int(self.resp_pkts),
            "duration": float(self.duration),
            "proto": _proto_name(self.proto),
            # alignment metadata (ignored by feature engineering)
            "flow_key": self.key,
            "orig_ip": self.orig_ip,
            "orig_port": int(self.orig_port),
            "resp_ip": resp_ip,
            "resp_port": int(resp_port),
        }


def _proto_name(proto: int) -> str:
    return {PROTO_TCP: "tcp", PROTO_UDP: "udp", PROTO_ICMP: "icmp"}.get(proto, "other")


# --------------------------------------------------------------------------- #
# Flow table                                                                  #
# --------------------------------------------------------------------------- #

@dataclass
class FlowBuilderConfig:
    """Timeouts mirror Zeek defaults closely enough for parity work.

    * ``active_timeout``: a long-lived flow is flushed even if still active, so
      a slow scan does not sit in memory forever.
    * ``idle_timeout``: a flow with no packets for this long is considered done.
    * ``tcp_close_grace``: after teardown we wait a moment for stragglers.
    """

    active_timeout: float = 3600.0
    idle_timeout: float = 60.0
    tcp_close_grace: float = 1.0
    byte_accounting: ByteAccounting = ByteAccounting.L4_PAYLOAD
    max_table_size: int = 200_000   # backpressure guard for the edge/gateway


class FlowBuilder:
    """Stateful bidirectional flow assembler.

    Feed it packets with :meth:`add`; it yields completed flows as raw records.
    Call :meth:`flush` to force-expire everything (end of a PCAP, shutdown).
    The class holds no global state, so multiple builders can run side by side
    (e.g. one per monitored VLAN).
    """

    def __init__(self, config: Optional[FlowBuilderConfig] = None):
        self.cfg = config or FlowBuilderConfig()
        self._flows: Dict[FlowKey, Flow] = {}
        self._last_gc = 0.0
        self.stats = {"packets": 0, "flows_emitted": 0, "evictions": 0}

    # -- ingestion -------------------------------------------------------- #
    def add(self, pkt: PacketMeta) -> List[Dict[str, object]]:
        """Process one packet; return any flows that completed as a result."""
        self.stats["packets"] += 1
        key, _forward = canonical_key(pkt)
        flow = self._flows.get(key)
        if flow is None:
            flow = Flow(
                key=key,
                proto=pkt.proto,
                first_ts=pkt.ts,
                last_ts=pkt.ts,
                orig_ip=pkt.src_ip,
                orig_port=pkt.src_port,
            )
            self._flows[key] = flow
        flow.update(pkt)

        emitted: List[Dict[str, object]] = []
        if flow.state == FlowState.CLOSED:
            emitted.append(self._evict(key))

        # Opportunistic, amortised GC keyed off the stream clock so behaviour is
        # deterministic in replay (no wall-clock dependence).
        if pkt.ts - self._last_gc >= self.cfg.idle_timeout:
            emitted.extend(self._gc(now=pkt.ts))
            self._last_gc = pkt.ts

        # Hard backpressure: never let the table grow unbounded on the edge.
        if len(self._flows) > self.cfg.max_table_size:
            emitted.extend(self._gc(now=pkt.ts, force_oldest=True))

        return emitted

    def add_many(self, packets: Iterable[PacketMeta]) -> Iterator[Dict[str, object]]:
        for pkt in packets:
            yield from self.add(pkt)

    # -- expiry ----------------------------------------------------------- #
    def _gc(self, now: float, force_oldest: bool = False) -> List[Dict[str, object]]:
        out: List[Dict[str, object]] = []
        expired: List[FlowKey] = []
        for key, flow in self._flows.items():
            idle = now - flow.last_ts
            age = now - flow.first_ts
            if (
                idle >= self.cfg.idle_timeout
                or age >= self.cfg.active_timeout
                or (flow.state == FlowState.CLOSING and idle >= self.cfg.tcp_close_grace)
            ):
                expired.append(key)
        for key in expired:
            out.append(self._evict(key))
        if force_oldest and not out and self._flows:
            oldest = min(self._flows, key=lambda k: self._flows[k].first_ts)
            out.append(self._evict(oldest))
            self.stats["evictions"] += 1
        return out

    def flush(self) -> List[Dict[str, object]]:
        """Emit every remaining flow (call at end-of-capture / shutdown)."""
        out = [self._evict(k) for k in list(self._flows.keys())]
        return out

    def _evict(self, key: FlowKey) -> Dict[str, object]:
        flow = self._flows.pop(key)
        self.stats["flows_emitted"] += 1
        return flow.to_raw_record()


# --------------------------------------------------------------------------- #
# Raw records -> unified 10-feature space (THE parity-critical bridge)        #
# --------------------------------------------------------------------------- #

def raw_records_to_unified(records: List[Dict[str, object]]) -> pd.DataFrame:
    """Lift a batch of raw flow records into the canonical 10-feature space.

    This calls the *thesis* `build_unified_features_ton` with no modification.
    If this function and the training pipeline ever disagree, it is a bug here,
    not a modelling choice — which is the whole design goal.
    """
    if not records:
        return pd.DataFrame()
    df = pd.DataFrame(records)
    # Guarantee the raw schema is present even for degenerate batches.
    for col in RAW_TON_FLOW_FIELDS:
        if col not in df.columns:
            df[col] = 0
    return build_unified_features_ton(df)


# --------------------------------------------------------------------------- #
# scapy adapters (optional; only needed for real captures)                    #
# --------------------------------------------------------------------------- #

def iter_pcap(path: str, accounting: ByteAccounting = ByteAccounting.L4_PAYLOAD
              ) -> Iterator[PacketMeta]:
    """Yield :class:`PacketMeta` from a PCAP file. Requires scapy.

    Kept lazy (PcapReader) so multi-GB captures stream instead of loading whole.
    """
    from scapy.all import PcapReader  # local import: scapy optional at runtime
    from scapy.layers.inet import IP, TCP, UDP, ICMP

    with PcapReader(path) as reader:
        for pkt in reader:
            meta = _scapy_to_meta(pkt, accounting, IP, TCP, UDP, ICMP)
            if meta is not None:
                yield meta


def iter_live(iface: str, accounting: ByteAccounting = ByteAccounting.L4_PAYLOAD,
              bpf_filter: str = "ip") -> Iterator[PacketMeta]:
    """Yield :class:`PacketMeta` from a live interface. Requires scapy + root."""
    from scapy.all import sniff
    from scapy.layers.inet import IP, TCP, UDP, ICMP

    queue: List[PacketMeta] = []

    def _cb(pkt):
        meta = _scapy_to_meta(pkt, accounting, IP, TCP, UDP, ICMP)
        if meta is not None:
            queue.append(meta)

    # store=False keeps memory flat; we drain the closure queue between bursts.
    for _ in sniff(iface=iface, filter=bpf_filter, store=False, prn=_cb, count=0):
        while queue:
            yield queue.pop(0)


def _scapy_to_meta(pkt, accounting, IP, TCP, UDP, ICMP) -> Optional[PacketMeta]:
    if IP not in pkt:
        return None
    ip = pkt[IP]
    proto = int(ip.proto)
    src_port = dst_port = 0
    flags = 0
    if TCP in pkt:
        src_port, dst_port = int(pkt[TCP].sport), int(pkt[TCP].dport)
        flags = int(pkt[TCP].flags)
    elif UDP in pkt:
        src_port, dst_port = int(pkt[UDP].sport), int(pkt[UDP].dport)

    if accounting == ByteAccounting.IP_LEN:
        n_bytes = int(ip.len)
    else:  # L4_PAYLOAD: bytes above the transport header
        payload = bytes(pkt[IP].payload.payload) if hasattr(pkt[IP].payload, "payload") else b""
        n_bytes = len(payload)

    return PacketMeta(
        ts=float(pkt.time),
        proto=proto,
        src_ip=str(ip.src),
        dst_ip=str(ip.dst),
        src_port=src_port,
        dst_port=dst_port,
        n_bytes=n_bytes,
        tcp_flags=flags,
    )
