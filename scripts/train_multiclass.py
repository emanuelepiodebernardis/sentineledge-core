#!/usr/bin/env python3
"""
SentinelEdge — multiclass training (names the attack class)
==========================================================

The binary model says *attack vs normal*; this one says *which* attack
(``scanning`` / ``dos`` / ``ddos`` / ``ransomware`` / …). It trains the exact
same serving pipeline as ``train_example.py`` — ``build_unified_preprocessor()``
+ LightGBM on the **unified 10-feature space** — but on the TON_IoT ``type``
column instead of ``label``. The resulting ``.joblib`` plugs straight into the
gateway with ``--multiclass``, activating the dormant per-class severity/threat
scoring (a ``ddos`` outranks a ``scanning``).

Usage
-----
    python scripts/train_multiclass.py                    # auto-detects data/…csv
    python scripts/train_multiclass.py --csv data/ton.csv
    python scripts/train_multiclass.py --out data/multiclass_lightgbm.joblib
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

warnings.filterwarnings("ignore")

from sentineledge.feature_engine import (
    build_unified_features_ton,
    build_unified_preprocessor,
    ALL_UNIFIED_FEATURES,
)


def _make_synthetic_raw_mc(n: int = 24000, seed: int = 42) -> tuple[pd.DataFrame, np.ndarray]:
    """Synthetic raw TON flows across a few classes (mechanics only, DEMO).

    Four separable profiles so the pipeline trains end-to-end with no data:
    normal, scanning (many tiny asymmetric flows), dos (high src burst), ddos
    (extreme asymmetry, short). NOT a substitute for the real dataset.
    """
    rng = np.random.RandomState(seed)
    classes = np.array(["normal", "scanning", "dos", "ddos"])
    y = rng.randint(0, 4, n)
    prof = {
        0: dict(src=(2, 3000), dst=(2, 3000), sp=(1, 80), dp=(1, 80), dur=(12, 0.01)),
        1: dict(src=(1.2, 600), dst=(1.1, 200), sp=(1, 12), dp=(1, 4), dur=(0.5, 0.005)),
        2: dict(src=(3, 9000), dst=(1.2, 1200), sp=(50, 300), dp=(1, 30), dur=(2, 0.01)),
        3: dict(src=(2, 14000), dst=(1.0, 400), sp=(80, 400), dp=(1, 10), dur=(1, 0.005)),
    }
    src = np.zeros(n); dst = np.zeros(n); spk = np.zeros(n, int)
    dpk = np.zeros(n, int); dur = np.zeros(n)
    for c, p in prof.items():
        m = y == c
        k = int(m.sum())
        src[m] = rng.gamma(p["src"][0], p["src"][1], k)
        dst[m] = rng.gamma(p["dst"][0], p["dst"][1], k)
        spk[m] = rng.randint(p["sp"][0], p["sp"][1] + 1, k)
        dpk[m] = rng.randint(p["dp"][0], p["dp"][1] + 1, k)
        dur[m] = rng.rand(k) * p["dur"][0] + p["dur"][1]
    raw = pd.DataFrame({
        "src_bytes": src.astype(int), "dst_bytes": dst.astype(int),
        "src_pkts": spk, "dst_pkts": dpk, "duration": dur,
        "proto": rng.choice(["tcp", "udp", "icmp"], n),
    })
    return raw, classes[y]


def _load_raw(csv_path: str | None) -> tuple[pd.DataFrame, np.ndarray, bool]:
    if csv_path:
        df = pd.read_csv(csv_path)
        if "type" not in df.columns:
            raise SystemExit("error: multiclass training needs a `type` column in the CSV")
        y = df["type"].astype(str).to_numpy()
        return df, y, True
    raw, y = _make_synthetic_raw_mc()
    return raw, y, False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SentinelEdge multiclass training")
    ap.add_argument("--csv", default=None, help="real TON_IoT CSV (omit for synthetic DEMO)")
    ap.add_argument("--out", default="data/multiclass_lightgbm.joblib")
    ap.add_argument("--n-estimators", type=int, default=400)
    ap.add_argument("--learning-rate", type=float, default=0.05)
    ap.add_argument("--num-leaves", type=int, default=63)
    args = ap.parse_args(argv)

    try:
        from lightgbm import LGBMClassifier
    except ImportError:
        print("error: lightgbm not installed (pip install lightgbm)", file=sys.stderr)
        return 2
    import joblib
    from sklearn.model_selection import train_test_split
    from sklearn.pipeline import Pipeline
    from sklearn.metrics import f1_score, accuracy_score, classification_report

    if args.csv is None:
        _default = Path("data/train_test_network.csv")
        if _default.exists():
            args.csv = str(_default)
            print(f"[train-mc] auto-detected real dataset: {_default}")

    raw, y, is_real = _load_raw(args.csv)
    tag = "REAL" if is_real else "DEMO (synthetic)"
    classes, counts = np.unique(y, return_counts=True)
    print(f"[train-mc] mode: {tag} | rows: {len(raw)} | classes: {len(classes)}")
    print("[train-mc] class counts: "
          + ", ".join(f"{c}:{n}" for c, n in zip(classes, counts)))

    X = build_unified_features_ton(
        raw.drop(columns=[c for c in ["label", "type"] if c in raw]))
    X = X[ALL_UNIFIED_FEATURES]

    Xtr, Xte, ytr, yte = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)

    pipe = Pipeline([
        ("preprocessor", build_unified_preprocessor()),
        ("model", LGBMClassifier(
            objective="multiclass", n_estimators=args.n_estimators,
            learning_rate=args.learning_rate, num_leaves=args.num_leaves,
            subsample=0.9, colsample_bytree=0.9, max_bin=255,
            class_weight="balanced", random_state=42, n_jobs=-1, verbose=-1,
        )),
    ])
    print(f"[train-mc] fitting on {len(Xtr)} samples, {X.shape[1]} unified features...")
    pipe.fit(Xtr, ytr)

    pred = pipe.predict(Xte)
    metrics = {
        "mode": tag,
        "accuracy": round(float(accuracy_score(yte, pred)), 4),
        "macro_f1": round(float(f1_score(yte, pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(yte, pred, average="weighted", zero_division=0)), 4),
        "n_train": int(len(Xtr)), "n_test": int(len(Xte)),
        "classes": [str(c) for c in pipe.named_steps["model"].classes_],
    }
    print("[train-mc] metrics:", json.dumps(
        {k: v for k, v in metrics.items() if k != "classes"}, indent=2))
    print("[train-mc] per-class:\n" + classification_report(yte, pred, zero_division=0))

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, out)
    out.with_suffix(".meta.json").write_text(json.dumps({
        "produced_by": "scripts/train_multiclass.py",
        "source": args.csv or "synthetic generator (DEMO)",
        "is_real_data": is_real,
        "feature_space": ALL_UNIFIED_FEATURES,
        "metrics": metrics,
    }, indent=2))
    print(f"[train-mc] saved model -> {out}")
    print(f"[train-mc] saved provenance -> {out.with_suffix('.meta.json')}")
    print(f"[train-mc] run the gateway with: "
          f"--detector lightgbm --multiclass --model {out}")
    if not is_real:
        print("[train-mc] NOTE: DEMO model on synthetic data — pipeline wiring only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
