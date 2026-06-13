# Multiclass detection (V2)

V1 answers *attack vs normal*. V2 adds detectors that name **which** attack —
`scanning` / `dos` / `ddos` / `ransomware` / … — trained on the TON_IoT `type`
column over the same unified 10-feature space. This activates machinery that was
already present but dormant in V1: per-class `severity` and the `threat_score`
(a `ddos` now outranks a `scanning` in triage).

## What was added

- `MulticlassSklearnDetector` and `KANMulticlassDetector` in the detection
  registry, behind `DetectionRegistry.load_multiclass(kind, path)`.
- Gateway `--multiclass` flag: events carry the predicted `attack_class`,
  `p_attack = 1 - P(normal)`, and a class-weighted `threat_score`; `normal`
  flows are skipped.
- `scripts/train_multiclass.py` (LightGBM on `type`) and
  `scripts/export_kan_multiclass.py` (single-layer Chebyshev KAN, with a 100 %
  faithfulness check between the saved detector and the trained model).

The KAN serving runtime reproduces the trained multiclass KAN's predicted class
**100 %** of the time — the same correctness property the binary KAN guarantees,
now for the multiclass head that a multiclass LUT would approximate.

## Real numbers (unified 10-feature space, 211,043 flows, 10 classes)

| Model | Accuracy | Macro-F1 | Weighted-F1 |
|---|---|---|---|
| LightGBM (multiclass) | 0.761 | 0.735 | 0.765 |
| Chebyshev KAN (single-layer) | 0.643 | 0.530 | — |

LightGBM per-class F1: injection 0.97, normal 0.94, ddos 0.92, password 0.86,
backdoor 0.78, mitm 0.72, dos 0.68, xss 0.57, scanning 0.52, ransomware 0.40.

## The honest finding

The same 10 unified features that make **binary** detection easy (F1 ≈ 0.98)
are **not enough to cleanly separate all 10 attack types**. The split is
informative:

- **Well separated** (high F1): `ddos`, `injection`, `normal`, `password` —
  these have distinctive flow shapes (asymmetry, burst, duration).
- **Confused** (low F1): `ransomware`, `xss`, `scanning` — their flow-level
  statistics overlap with other classes; distinguishing them needs payload or
  protocol features the unified space deliberately drops.

This is a property of the **feature space**, not a bug: the unified 10 features
were chosen to be reconstructable live from raw packets by the FlowBuilder
(that is what makes train/serve parity possible). They buy strong binary
detection and good *coarse* multiclass — crucially, the **high-severity** classes
(`ddos`, `dos`, `injection`) are among the better-separated ones, which is what
matters most for triage. Full fine-grained 10-class fidelity would require a
richer feature set (the thesis's higher multiclass numbers use the full ~95
features), trading away live servability.

## Live on real captured traffic

Running the multiclass gateway over the real phone-scan capture
(`attack_lab/capture.pcap`, 4,425 packets, 1,074 flows) classifies 1,066 attack
flows as:

| Class | Flows | Threat (p≈1) |
|---|---|---|
| scanning | 862 | 40 |
| backdoor | 176 | 95 |
| dos | 14 | 80 |
| password | 5 | 60 |
| mitm | 3 | 68 |
| ddos | 3 | 90 |
| injection | 3 | 60 |

Two things this shows:

1. **The dominant label is correct.** The capture *was* an nmap scan, and
   `scanning` is by far the most-predicted class (862/1,066) — the system reads
   the nature of the traffic correctly, and the per-class threat scoring is live
   (a `scanning` scores 40, a `backdoor` 95).
2. **The feature-space limitation, observed in the wild.** 176 scan flows are
   mislabelled `backdoor` — scan and backdoor both look like short, asymmetric
   TCP connections, and the unified 10 features cannot separate them. This is the
   exact confusion the section above predicts, now demonstrated on real traffic
   rather than only argued. It is also the natural motivation for the next step
   (online SHAP: showing *why* a flow was placed in a class).



```bash
# real models (needs data/train_test_network.csv)
python scripts/train_multiclass.py
python scripts/export_kan_multiclass.py

# run the gateway naming attack classes
python gateway/service.py --detector lightgbm --multiclass \
    --model data/multiclass_lightgbm.joblib --pcap attack_lab/capture.pcap
```

Without the CSV both scripts fall back to a synthetic 4-class DEMO so the
pipeline runs end-to-end with zero data.
