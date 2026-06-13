# edge/ — Microcontroller runtime

The edge firmware already exists in the two source repositories and is the
crown jewel of this project. This directory documents how it plugs into
SentinelEdge; it does not duplicate the C/C++ sources (keep them where the
hardware benchmarks live, vendor them here at integration time).

## What the edge does — and does NOT do
* **Does:** run a *quantised classifier* (KAN-LUT, or an INT8 tree ensemble) on
  a pre-computed 10-feature vector, in a few KB of SRAM, in tens of microseconds.
* **Does NOT:** build flows from raw packets, run SHAP, or terminate TLS to the
  cloud. Those live on the gateway. The edge is the *cheap, fast classifier* —
  which is precisely the project's differentiator. See `../docs/architecture.md`.

## Existing, measured artefacts (from the source repos)
| Channel              | Source repo / path                         | Footprint | Latency |
|----------------------|--------------------------------------------|-----------|---------|
| KAN → LUT (uint8)    | `IDS-KAN/mcu/*`, `scripts/export_lut*.py`  | ~5.4 KB   | see below |
| LightGBM INT8        | `iot-audit/ids_hw/ids_esp32_lgb/`          | —         | —       |
| XGBoost INT8         | `iot-audit/ids_hw/ids_esp32_xgb/`          | —         | —       |
| Decision Tree (d=5)  | `iot-audit/ids_hw/ids_*_tree/`             | 4.76 KB   | ~36–48 µs (Mega) |
| Logistic Regression  | `iot-audit/ids_hw/ids_*_logreg/`           | 3.20 KB   | ~1.3 µs (Mega) |

Measured KAN/quantisation latency (from `IDS-KAN/results/latency_benchmark.csv`):

| Board            | float    | integer | fully-integer | speedup |
|------------------|----------|---------|---------------|---------|
| Arduino Mega 2560| 2851 µs  | 680 µs  | 357 µs        | 8.0×    |
| ESP32-C3         | 1665 µs  | 207 µs  | 38 µs         | 44×     |

The KAN-LUT decision matches floating-point inference on **99.95%** of the test
set, and the ~5.4 KB LUT fits inside the Arduino Mega's 8 KB SRAM.

## Integration contract
The gateway and the edge agree on exactly one thing: the **order and definition
of the 10 unified features** (`sentineledge/feature_engine`). The edge receives
(or computes, in self-monitoring mode) a vector in that order and returns a
class + probability. Keep the C feature order in sync with
`UNIFIED_NUMERIC_FEATURES` — a single test asserting that ordering is the
cheapest insurance against a silent train/serve skew.
