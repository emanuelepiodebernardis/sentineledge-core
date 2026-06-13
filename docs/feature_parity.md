# Feature parity — the number that belongs in the README

## Why this matters more than another accuracy point
`iot-audit` and `IDS-KAN` prove the models score well on a CSV whose flow
features were computed *offline* by Zeek/Argus. A deployed IDS sees packets. If
the features computed online differ from the training features, the published
metrics are meaningless in production (train/serve skew). Parity is the bridge.

## Two layers of parity, two guarantees
1. **Feature-engineering parity — guaranteed by construction.** The live path
   calls the *exact* thesis function `build_unified_features_ton` (vendored in
   `sentineledge/feature_engine`). The 6 raw fields → 10 features mapping is
   therefore identical in training and serving. The synthetic self-test proves
   the round trip is bit-exact (rel-error 0.0 on every field).
2. **Flow-aggregation parity — measured against Zeek.** The only thing that can
   still drift is *how flows are assembled* from packets. `flow_builder/parity.py`
   compares the FlowBuilder's per-flow (src/dst bytes+pkts, duration, proto)
   against the Zeek `conn.log` for the *same* PCAP, and reports the fraction of
   flows on which a model makes the **same decision** from each source.

## Run it
```bash
# mechanics check (CI, no data needed) — must print rel-error 0.0
python scripts/run_parity.py --self-test

# real number: capture a PCAP, build conn.log with Zeek, compare
zeek -r capture.pcap
python scripts/run_parity.py --pcap capture.pcap --conn-log conn.log \
       --detector lightgbm --model data/binary_lightgbm.joblib
```

## Known caveats (be honest in the write-up)
- **Byte accounting**: Zeek `orig_bytes`/`resp_bytes` count L4 payload. Match it
  with `ByteAccounting.L4_PAYLOAD` (default). If your training conn.log used a
  different convention, switch the knob — the parity test will reveal a mismatch
  as a systematic per-field error.
- **Flow timeouts**: defaults approximate Zeek; tune `FlowBuilderConfig` if your
  conn.log used non-default timeouts, or flows will split/merge differently.
- **Endpoint-aware alignment**: each emitted flow record carries its canonical
  5-tuple (`flow_key`), and `parity_against_zeek` inner-joins on it exactly and
  order-independently. A sorted-raw-tuple method remains only as a fallback for
  frames that lack the key.

## Worked drift example you already own
`feature_engine.compute_distribution_shift` plus the TON→CIC pair from the thesis
is a ready-made, *labelled* demonstration of what a real covariate-drift alarm
looks like on these 10 features. Use it as the drift chapter's case study.
