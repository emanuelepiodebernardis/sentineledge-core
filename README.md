# SentinelEdge Core

**Real-time edge intrusion detection for IoT/IIoT devices.**
A unified, runnable Phase-1 system built on two prior works:
[`iot-audit`](https://github.com/emanuelepiodebernardis/iot-audit) (ML-IDS pipeline,
quantisation, MCU deployment) and
[`IDS-KAN`](https://github.com/emanuelepiodebernardis/IDS-KAN) (Kolmogorov–Arnold
Networks quantised to look-up tables for microcontrollers).

---

## Key results

> **KAN-LUT intrusion detection runs on an Arduino Mega 2560 in ~5.4 KB of SRAM
> with 99.95% agreement with floating-point inference**, and at **38 µs/inference
> on ESP32-C3 (44× faster than float)** after full integer quantisation.

> **Train/serve feature parity is verifiable, not assumed.** The live flow
> builder feeds the *same* feature-engineering code used for training, and a
> parity harness measures it. The mechanics self-test reconstructs every raw
> flow field with **0.0 relative error**:
>
> ```bash
> python scripts/run_parity.py --self-test
> ```

> **Validated on real traffic.** On **1,033 flows captured live** (a Wi-Fi scan
> of a LAN device + background traffic), the FlowBuilder produced **byte-identical
> features and 100% identical model decisions** vs an independent tshark-based
> reference. See [`docs/real_traffic_validation.md`](docs/real_traffic_validation.md).

Latency / footprint come from the consolidated
[`docs/hardware_validation.md`](docs/hardware_validation.md)
(sources: `IDS-KAN/results/latency_benchmark.csv`, `iot-audit/ids_hw/`).

---

## What this is (and is not)

This repo ships **V1**: capture → flows → unified features → detection → signed
event → drift monitoring, end-to-end, on real models. The broader Edge-to-Cloud
platform (dashboard, federated learning, digital twin) is a documented
**roadmap**, not empty folders. See [`docs/roadmap.md`](docs/roadmap.md).

The deliberate design choices that make it credible:

- **One feature definition for training and serving.** `feature_engine` vendors
  the thesis `build_unified_features_ton`; the live `flow_builder` calls it
  unchanged, so the 10-feature space is identical on both sides — *parity by
  construction*. (The flow *aggregation* is what the Zeek parity test measures.)
- **The MCU is the cheap classifier, not the sensor.** Flow building, TLS, and
  SHAP run on the gateway; the edge runs a quantised KAN-LUT / INT8 model in a
  few KB. This is the project's real differentiator. See
  [`docs/architecture.md`](docs/architecture.md).
- **The control plane is secured.** Events are HMAC-signed and shipped over TLS;
  the broker refuses anonymous/plaintext. See [`docs/security.md`](docs/security.md).

---

## Quickstart

> **Windows:** there is no `make`. Use the bundled `run.ps1` task runner with the
> same target names: `.\run.ps1 install`, `.\run.ps1 parity-real`,
> `.\run.ps1 train`, `.\run.ps1 export-kan`, `.\run.ps1 demo`, `.\run.ps1 test`.

```bash
pip install -r requirements-dev.txt

# 1) prove the flow builder reconstructs features exactly (no data needed)
make parity                  # -> rel-error 0.0, SELF-TEST: PASS

# 1b) prove the REAL-capture path works in your environment (needs scapy)
make parity-real             # generates a real sample.pcap + Zeek conn.log, runs parity

# 2) run the unit suite
make test                    # 16 passed

# 3) see the whole pipeline run on synthetic traffic with a real trained model
#    (drop a thesis model into data/, e.g. binary_lightgbm.joblib)
make demo
# [ATTACK] p=0.971 threat= 78 proto=tcp detector=lightgbm
# processed 9857 packets, 537 flows, 197 attack events (detector=lightgbm)

# 4) reproduce the model yourself (no mystery binary)
make train                                   # synthetic DEMO model, zero data needed
python scripts/train_example.py --csv data/train_test_network.csv   # the real model

# 5) export the KAN so --detector kan runs end-to-end like LightGBM
make export-kan                              # writes data/kan_params.npz (+ faithfulness check)
```

Every shipped model has a `*.meta.json` provenance sidecar (source, dataset,
feature space, how to regenerate), so no binary in the repo is unexplained.

Both detector backends run over the identical pipeline:

```bash
python scripts/demo_offline.py --detector lightgbm --model data/binary_lightgbm.joblib
python scripts/demo_offline.py --detector kan      --model data/kan_params.npz
```

Run over a real capture or live interface:

```bash
python scripts/run_gateway.py --detector lightgbm \
    --model data/binary_lightgbm.joblib --pcap capture.pcap
python scripts/run_gateway.py --detector kan \
    --model data/kan_params.npz --iface eth0        # needs root + scapy
```

**Name the attack class (V2).** Train on the TON_IoT `type` column and run the
gateway with `--multiclass` to get `scanning` / `dos` / `ddos` / … instead of a
generic "attack", with per-class threat scoring. See
[`docs/multiclass.md`](docs/multiclass.md) for the real numbers and an honest
note on the feature-space trade-off.

```bash
make train-multiclass        # LightGBM on `type`  -> data/multiclass_lightgbm.joblib
python scripts/run_gateway.py --detector lightgbm --multiclass \
    --model data/multiclass_lightgbm.joblib --pcap capture.pcap
```

Bring up the secured stack (TLS MQTT broker + gateway):

```bash
cd deploy/mosquitto && ./gen_certs.sh && cd ..
docker compose up
```

---

## Repository layout

```
sentineledge-core/
├── sentineledge/
│   ├── feature_engine/     # vendored thesis feature engineering = single source of truth
│   ├── flow_builder/       # NEW: live packets -> flows -> 10 features + parity harness
│   ├── detection/          # one interface over sklearn pipelines + KAN runtime
│   ├── events/             # signed DetectionEvent + TLS MQTT publisher + threat score
│   ├── mlops/              # label-free drift detection (PSI / KS)
│   └── explainability/     # gateway-side SHAP (never on the edge)
├── gateway/                # orchestrator service (PCAP / live / in-memory)
├── edge/                   # how the existing MCU firmware plugs in (docs + contract)
├── attack_lab/             # reproducible scan / dos / mitm / benign traffic
├── deploy/                 # docker-compose + Mosquitto TLS config
├── scripts/                # run_parity, run_gateway, demo_offline
├── tests/                  # pytest suite (runs without hardware/broker/Zeek)
└── docs/                   # architecture, roadmap, security, threat_model, feature_parity
```

---

## How the two source projects map in

| Source artefact | Role here |
|---|---|
| `section_310_unified_feature_engineering.py` | `feature_engine` — canonical 10-feature space |
| `utils.py` (preprocessor, model factory, metrics) | vendored as `_thesis_utils.py` |
| trained `*.joblib` pipelines (LightGBM, RF, …) | loaded by `DetectionRegistry` |
| `IDS-KAN/src/kan_chebyshev.py` | `KANDetector` serving runtime |
| `IDS-KAN/mcu/*`, `iot-audit/ids_hw/*` | `edge/` integration contract |
| TON→CIC `compute_distribution_shift` | worked example for `mlops` drift |

---

## On the CV (defensible, no inflation)

> Designed and deployed a lightweight AI-based Intrusion Detection System for
> resource-constrained IoT devices (Arduino Mega 2560, ESP32-C3). Built a
> quantised KAN→LUT inference pipeline matching floating-point predictions to
> 99.95% within microcontroller memory limits, and a real-time flow-feature
> engine with verified train/serve parity, signed TLS event transport, and
> label-free drift monitoring.

## Credits & license
Pipeline, preprocessing, reference models: `iot-audit`. KAN + LUT deployment:
`IDS-KAN` (LUT infrastructure from `lut-kan`, O. Kuznetsov). TON_IoT dataset:
Moustafa et al., UNSW Canberra (CC BY 4.0). MIT licensed.
