# Next steps — precise marching plan

This is the *operational* plan (what to do next, in order). For the phased
product vision (V1/V2/V3) see [`roadmap.md`](roadmap.md). The organising rule
here is **evidence before features**, and the split is between what a reviewer
can reproduce from a clone today vs what needs the author's hardware/data.

## Block A — closeable from a clone (no hardware, no private data)

1. **KAN export → `.npz`** ✅ *done* (`scripts/export_kan.py`, `make export-kan`).
   Rebuilds the trained Chebyshev KAN on the unified 10-feature space, captures
   the train-fit z-score, and writes the `.npz` that `KANDetector` consumes,
   with a faithfulness check (saved detector reproduces the trained KAN's
   decisions). Unlocks `--detector kan` end-to-end, so the "registry over three
   backends" claim is verifiable, not just true in code.

2. **Edge↔gateway feature-order test.** ✅ *done*. `edge/feature_order.h` is
   generated from `UNIFIED_NUMERIC_FEATURES` (`scripts/gen_feature_order.py`,
   `make gen-feature-order`); a test asserts the committed header stays in sync,
   so MCU feature-order skew fails CI instead of shipping silently.

3. **Endpoint-aware parity alignment.** ✅ *done*. Every emitted flow record now
   carries its canonical 5-tuple (`flow_key`), and `parity_against_zeek` does an
   exact, order-independent inner join against the Zeek `conn.log` (test proves
   it matches even with rows in opposite order). The sorted-tuple method remains
   only as a fallback. Step 4 now yields a clean number.

## Block B — needs the author (hardware / real captures)

4. **Real-PCAP parity number.** ✅ *done*. Validated on 1,033 flows captured
   live (Wi-Fi scan of a LAN device + background traffic): byte-identical
   features and 100% identical model decisions vs an independent tshark
   reference. See `docs/real_traffic_validation.md`. (Canonical Zeek reference
   via Docker/WSL optional — packet/duration agreement would be at least as
   tight, since Zeek splits connections like the FlowBuilder.)

5. **Hardware Validation Report.** ✅ *done*. Consolidated in
   `docs/hardware_validation.md`: KAN-LUT 5.4 KB / 99.95 % agreement / 38 µs on
   ESP32-C3, plus the full per-model latency/SRAM/Flash/F1 table for Mega 2560
   and ESP32-C3. Power draw remains the one open measurement.

6. **Demo video.** attack → FlowBuilder → detection → MQTT event. The strongest
   multiplier; now that `make demo` runs, everything needed to record it exists.

## Block C — only after A+B are published: V2

Raspberry Pi gateway image, Grafana dashboard, online SHAP service, multiclass
at the edge. No Federated Learning / Digital Twin / Security Copilot until the
above are concrete evidence.

## Dependency chain
```
1 (KAN export) ─┐
                ├─> 4 (real-PCAP parity, incl. KAN backend)
3 (exact align)─┘
2 (order test) ──> guards 1 and 4
5, 6 ──> presentation, after 4
```

## V2 progress

- **Multiclass detection** ✅ *done*. `MulticlassSklearnDetector` + `KANMulticlassDetector` behind `DetectionRegistry.load_multiclass`, gateway `--multiclass`, training/export scripts, tests. Real (unified-10): LightGBM acc 0.761 / macro-F1 0.735; single-layer KAN acc 0.643 (100% serving faithfulness). See `docs/multiclass.md`. Activates the dormant per-class severity/threat scoring.
