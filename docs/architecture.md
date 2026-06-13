# Architecture (V1)

SentinelEdge Core is the **Phase-1, runnable** core of the larger SentinelEdge
vision. It does one thing end-to-end and does it honestly:

```
              authorised network / PCAP
                        │  raw packets
                        ▼
   ┌──────────────────────────────────────────┐
   │ FlowBuilder (sentineledge/flow_builder)   │  stateful bidirectional flows
   │  → 6 raw fields per flow                  │  src/dst bytes+pkts, dur, proto
   └──────────────────────────────────────────┘
                        │
                        ▼
   ┌──────────────────────────────────────────┐
   │ feature_engine  (THESIS code, vendored)   │  the SAME function used in
   │  build_unified_features_ton → 10 features │  training ⇒ parity by design
   └──────────────────────────────────────────┘
                        │
            ┌───────────┴───────────┐
            ▼                       ▼
   ┌─────────────────┐     ┌─────────────────────┐
   │ EDGE classifier │     │ GATEWAY classifier  │
   │ KAN-LUT / INT8  │     │ LightGBM / RF / KAN │  DetectionRegistry
   │ µs, KB of SRAM  │     │ + SHAP explanation  │
   └─────────────────┘     └─────────────────────┘
                        │
                        ▼
   ┌──────────────────────────────────────────┐
   │ events: signed DetectionEvent over MQTT/TLS│  HMAC + TLS, threat score
   └──────────────────────────────────────────┘
                        │
                        ▼
   ┌──────────────────────────────────────────┐
   │ mlops: PSI / KS drift on input features    │  label-free monitoring
   └──────────────────────────────────────────┘
```

## The topology decision (read this before coding)
Where does capture + flow building run? Three honest options:

1. **MCU self-monitoring** — the device classifies only its own traffic. Simple,
   true, but protects one device, not a network. Document it as a *mode*.
2. **ESP32 promiscuous Wi-Fi sensor** — sees 802.11 frames only; no full TCP
   flows on an encrypted network. Fragile; not the V1 default.
3. **Gateway capture (recommended V1)** — a Raspberry Pi / mirrored switch port
   captures, the FlowBuilder runs on the gateway, and the MCU is the cheap
   *classifier*. Write the flow builder once in Python, not in 8 KB of SRAM.

V1 ships option 3, with option 1 as a documented variant. This shifts the story
to its strongest, defensible form: **the MCU is the ultra-low-cost classifier**,
not the sensor.

## Why SHAP is gateway-side
TreeSHAP/KernelSHAP need the full model and far more memory than an MCU has. The
edge emits class + probability; explanations are computed where the full model
lives. Claiming SHAP-on-ESP32 would not survive a technical interview.
