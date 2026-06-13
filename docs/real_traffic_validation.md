# Real-traffic validation

The synthetic self-test (`make parity`) proves the FlowBuilder reconstructs
features *mechanically* with zero error. This document records the first
validation on **real captured traffic** — the result that turns "clone, run,
verify" into "verified on a live capture".

## Setup

- **Capture:** live traffic captured on a Wi-Fi interface (`dumpcap`) while an
  `nmap` SYN/service scan ran against a LAN device the author owns (a phone),
  alongside the host's normal background traffic. ~4,400 packets, ~6.5 MB pcap.
- **Reference (ground truth):** flows aggregated independently by **tshark**
  (Wireshark's dissector engine — a separate codebase from SentinelEdge),
  converted to a Zeek-format `conn.log` via `scripts/conn_log_from_tshark.py`.
  tshark and the FlowBuilder both count L4 payload bytes, so the byte semantics
  are directly comparable.
- **Live path under test:** the same pcap streamed through
  `iter_pcap → FlowBuilder → unified features`, then compared on the canonical
  5-tuple via `scripts/run_parity.py`.

## Result

| Metric | Value |
|---|---|
| Reference flows | 1,033 |
| FlowBuilder flows | 1,074 |
| Matched on 5-tuple | 1,033 (100% of reference) |
| **Model decision agreement** | **100.00%** |
| `src_bytes` / `dst_bytes` mean rel. error | **0.0000** |
| All byte-derived features, max \|Δ\| | **0.0** |
| `src_pkts` mean rel. error | 0.0082 |
| `dst_pkts` mean rel. error | 0.0077 |
| `duration` mean rel. error | 0.0095 |

## Interpretation

- **Bytes are identical** and, decisively, the **model makes the same decision
  on 100% of flows** whether features come from the offline reference or the
  live FlowBuilder. This is the train/serve parity the whole pipeline is built
  to guarantee, now confirmed on real traffic.
- **Packet/duration features differ by ~1% on average.** The cause is visible in
  the flow counts: the FlowBuilder produced 1,074 flows vs the reference's 1,033.
  The FlowBuilder is *stateful* — it closes a connection on TCP teardown
  (RST/FIN) and starts a new flow if the same 5-tuple reappears, which happens
  during a 1,000-port scan. The simple tshark reference groups purely by
  5-tuple. The ~41 extra flows (and the small packet/duration deltas) come from
  this connection-boundary handling.
- The FlowBuilder's behaviour here is the **more correct** one: Zeek also emits a
  separate connection per teardown. So against canonical Zeek (which splits
  connections like the FlowBuilder), the packet/duration agreement would be at
  least as tight — this tshark-referenced number is a conservative lower bound.
- Crucially, none of these sub-flow differences flips a detection: decision
  agreement stays at 100%.

## CV / README line (defensible)

> Train/serve flow-feature parity verified on 1,033 real captured flows:
> byte-identical features and 100% identical model decisions between an
> independent offline reference and the live FlowBuilder.

## Reproduce

```bash
# 1) capture (Windows): see attack_lab/capture_and_parity.ps1
# 2) build the reference conn.log with tshark (no Docker needed)
python scripts/conn_log_from_tshark.py --pcap attack_lab/capture.pcap --out attack_lab/conn.log
# 3) measure parity
python scripts/run_parity.py --pcap attack_lab/capture.pcap --conn-log attack_lab/conn.log \
    --detector lightgbm --model data/binary_lightgbm.joblib
```

For the canonical Zeek reference (instead of tshark), produce `conn.log` with
`zeek -r capture.pcap` (via Docker or WSL) and pass it to step 3.
