# Roadmap

The full SentinelEdge vision is an Edge-to-Cloud industrial security platform.
This repo deliberately ships **only V1**, built for real, so the project is
"clone, run, verify" rather than an architecture diagram with empty folders.
Everything beyond V1 lives here as a plan, not as stubs.

## V1 — SentinelEdge Core (this repository) ✅ buildable now
- [x] Unify the two repos behind one feature definition
- [x] **FlowBuilder**: live packets → 6 raw fields → 10 unified features
- [x] **Feature parity** harness + verifiable self-test (train/serve skew guard)
- [x] DetectionRegistry over sklearn pipelines + KAN, one interface
- [x] Signed (HMAC) detection events over **MQTT/TLS**, explicit threat score
- [x] Label-free **drift detection** (PSI + KS) on input features
- [x] Gateway service: PCAP / live / in-memory, runnable end-to-end
- [x] Reproducible **attack lab** (scan / dos / mitm / benign)
- [ ] On-board KAN-LUT latency + SRAM measurement (extend IDS-KAN results)
- [ ] Real PCAP + Zeek conn.log parity number for the README

## V2 — Platform (next)
- [ ] Raspberry Pi gateway image + systemd unit
- [ ] MQTT aggregator + **Grafana** dashboard (threat feed, drift panels)
- [ ] Online SHAP service (gateway), attach "why" to flagged events
- [ ] Multiclass at the edge (KAN multiclass already at 96.4% macro on 211k)
- [ ] Cross-domain study: quantised models under TON → CIC shift (research-grade)

## V3 — Vision (later)
- [ ] Federated learning across plants (no raw data leaves the node)
- [ ] Security Copilot (LLM agent: "why was this flagged, how to mitigate")
- [ ] Digital-twin lab (grown from `attack_lab/`)

## Sequencing rule
Each tier must be *demonstrable* before the next begins. The single milestone
that unblocks everything else is the real-PCAP parity number — once flows are
trustworthy, MQTT, dashboard, and the attack demo all sit on solid ground.
