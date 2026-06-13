# Hardware validation report

Consolidated on-device measurements for the SentinelEdge detectors, taken from
the two source projects. The point of the project is that AI intrusion detection
runs **on microcontrollers, within their memory and timing limits** — this
report is the evidence.

Sources: `IDS-KAN/results/latency_benchmark.csv`,
`iot-audit/ids_hw/results/benchmark_log.csv`, `…/summary_500.csv` (500-sample
runs), `IDS-KAN/README.md`.

## Target platforms

| Board | Core | Clock | SRAM | Notes |
|---|---|---|---|---|
| Arduino Mega 2560 | 8-bit AVR (ATmega2560) | 16 MHz | **8 KB** | Extreme constraint; the headline target |
| ESP32-C3 SuperMini | 32-bit RISC-V | 160 MHz | 400 KB | Wi-Fi-capable edge node |

## Headline: KAN → LUT on an 8 KB microcontroller

The Chebyshev KAN, quantised to a look-up table, is the differentiator:

| Property | Value |
|---|---|
| Total LUT memory | **≈ 5.4 KB** (L = 64) |
| Fits in Arduino Mega SRAM | **Yes** (5.4 KB of 8 KB) |
| Decision agreement, quantised vs float | **99.95 %** |
| Test accuracy | 0.975 |

KAN inference latency, by quantisation level:

| Board | Float | Integer | Fully-integer | Speed-up | Accuracy |
|---|---|---|---|---|---|
| Arduino Mega 2560 | 2851 µs | 680 µs | **357 µs** | 8.0× | 0.975 |
| ESP32-C3 | 1665 µs | 207 µs | **38 µs** | 44× | 0.975 |

A full-integer KAN classifies a flow in **38 µs on the ESP32-C3** and in
**357 µs on an 8-bit Arduino Mega**, while losing essentially nothing
(99.95 % decision agreement) versus floating point.

## Classical & quantised detectors on hardware (500-sample runs)

Measured end-to-end on device; accuracy 1.0 (95 % CI 99.2–100 %) on the
500-sample on-board test set.

| Model | Board | Latency (µs) | Flash size (KB) | SRAM used / limit (B) | F1 | ROC-AUC |
|---|---|---|---|---|---|---|
| Logistic Regression | Mega 2560 | 1270.2 | 3.20 | 1012 / 8192 | 0.9900 | 0.9945 |
| Decision Tree (d=5) | Mega 2560 | **35.7** | 4.76 | 1010 / 8192 | 0.9943 | 0.9856 |
| Logistic Regression | ESP32-C3 | 145.7 | 3.20 | 99 896 / 409 600 | 0.9900 | 0.9945 |
| Decision Tree (d=5) | ESP32-C3 | **3.0** | 4.76 | 99 896 / 409 600 | 0.9943 | 0.9856 |
| MLP (TFLite INT8) | ESP32-C3 | 805.7 | 13.03 | 407 924 / 409 600 | 0.9959 | 0.9993 |
| XGBoost (INT8) | ESP32-C3 | 8238.7 | 369.52 | 100 792 / 409 600 | 0.9989 | 1.0000 |
| LightGBM (INT8) | ESP32-C3 | 5563.3 | 73.85 | 106 392 / 409 600 | 0.9992 | 1.0000 |

## Offline model quality (for reference)

Unified 10-feature space (the space the live FlowBuilder serves):

| Model | Accuracy | F1 | ROC-AUC |
|---|---|---|---|
| LightGBM | 0.9749 | 0.9841 | 0.9874 |
| Random Forest | 0.9748 | 0.9841 | 0.9874 |
| KAN Chebyshev (binary) | — | 0.9694 | 0.9693 |
| XGBoost | 0.9742 | 0.9837 | 0.9870 |
| Logistic Regression | 0.9416 | 0.9633 | 0.9403 |

Multi-layer KAN, **multiclass** on the full 211 043-flow dataset: accuracy
0.9644, macro-F1 0.9177 (0.9652 excluding the heavily under-represented `mitm`
class, 1043 samples), weighted-F1 0.9663.

## What this demonstrates

- AI-based intrusion detection runs **inside 8 KB of SRAM** (KAN-LUT 5.4 KB) and
  classifies in **microseconds**, not milliseconds.
- Quantisation buys large speed-ups (up to 44× on ESP32-C3) at negligible
  accuracy cost (99.95 % decision agreement).
- There is a clear cost/accuracy ladder a deployment can pick from: a Decision
  Tree at 3 µs / 4.76 KB, the KAN-LUT at 38 µs / 5.4 KB, up to LightGBM-INT8 at
  near-perfect F1 but 73.85 KB and ~5.6 ms — letting the gateway/edge split be
  tuned to the hardware budget.

## Open measurements (future work)

- Power draw per inference (mA·µs) on both boards — not yet measured.
- On-board re-measurement after retraining on the current unified pipeline.
- Multiclass KAN-LUT at the edge (only binary KAN is LUT-deployed today).
