#!/usr/bin/env python3
"""
SentinelEdge — reproducible example training
===========================================

Why this file exists
--------------------
Shipping a pre-trained ``binary_lightgbm.joblib`` with no way to regenerate it
makes a reviewer trust a binary blob. This script removes that ask: it rebuilds
the *exact same* serving pipeline — ``build_unified_preprocessor()`` + LightGBM
on the **unified 10-feature space** — so training and serving share both the
feature definition *and* the preprocessing.

Two modes
---------
* ``--csv path/to/train_test_network.csv`` — the real Kaggle TON_IoT network CSV.
  Produces the genuine model. This is what the headline numbers come from.
* no ``--csv`` — a self-contained **synthetic** generator (same one used by
  ``IDS-KAN/src/kan_chebyshev.py``). Lets ``make train`` run with zero data and
  produces a model clearly stamped ``DEMO`` so nobody mistakes it for the real
  thing. The demo model is only meant to make the pipeline runnable end-to-end.

Usage
-----
    python scripts/train_example.py                       # synthetic DEMO model
    python scripts/train_example.py --csv data/ton.csv    # real model
    python scripts/train_example.py --csv ... --out data/binary_lightgbm.joblib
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


# --------------------------------------------------------------------------- #
# Data                                                                        #
# --------------------------------------------------------------------------- #

def _make_synthetic_raw_ton(n: int = 20000, seed: int = 42) -> pd.DataFrame:
    """Synthetic *raw* TON_IoT flows with a separable signal (mechanics only).

    Mirrors IDS-KAN's make_fake_raw_ton: attacks show more asymmetry/burst and
    shorter durations. NOT a substitute for the real dataset — it exists so the
    pipeline can be trained and demoed without any download.
    """
    rng = np.random.RandomState(seed)
    y = (rng.rand(n) > 0.35).astype(int)
    src = np.where(y == 1, rng.gamma(2, 8000, n), rng.gamma(2, 3000, n))
    dst = np.where(y == 1, rng.gamma(1.2, 1500, n), rng.gamma(2, 3000, n))
    spk = np.where(y == 1, rng.randint(1, 300, n), rng.randint(1, 80, n))
    dpk = np.where(y == 1, rng.randint(1, 40, n), rng.randint(1, 80, n))
    dur = np.where(y == 1, rng.rand(n) * 2 + 0.01, rng.rand(n) * 12 + 0.01)
    return pd.DataFrame({
        "src_bytes": src.astype(int), "dst_bytes": dst.astype(int),
        "src_pkts": spk, "dst_pkts": dpk, "duration": dur,
        "proto": rng.choice(["tcp", "udp", "icmp"], n),
        "label": y,
    })


def _load_raw(csv_path: str | None) -> tuple[pd.DataFrame, np.ndarray, bool]:
    if csv_path:
        df = pd.read_csv(csv_path)
        label_col = "label" if "label" in df.columns else df.columns[-1]
        y = df[label_col].astype(int).to_numpy()
        return df, y, True
    df = _make_synthetic_raw_ton()
    return df, df["label"].to_numpy(), False


# --------------------------------------------------------------------------- #
# Train                                                                       #
# --------------------------------------------------------------------------- #

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Reproducible SentinelEdge example training")
    ap.add_argument("--csv", default=None, help="real TON_IoT network CSV (omit for synthetic DEMO)")
    ap.add_argument("--out", default="data/binary_lightgbm.joblib")
    ap.add_argument("--n-estimators", type=int, default=400)
    ap.add_argument("--learning-rate", type=float, default=0.05)
    ap.add_argument("--num-leaves", type=int, default=31)
    args = ap.parse_args(argv)

    try:
        from lightgbm import LGBMClassifier
    except ImportError:
        print("error: lightgbm not installed (pip install lightgbm)", file=sys.stderr)
        return 2
    import joblib
    from sklearn.model_selection import train_test_split
    from sklearn.pipeline import Pipeline
    from sklearn.metrics import f1_score, roc_auc_score, accuracy_score

    # auto-detect the real dataset in data/ if no explicit --csv was given
    if args.csv is None:
        _default = Path("data/train_test_network.csv")
        if _default.exists():
            args.csv = str(_default)
            print(f"[train] auto-detected real dataset: {_default}")

    raw, y, is_real = _load_raw(args.csv)
    tag = "REAL" if is_real else "DEMO (synthetic)"
    print(f"[train] mode: {tag} | rows: {len(raw)} | attack rate: {y.mean()*100:.1f}%")

    # lift raw flows -> unified 13-col space using the SAME thesis function
    X = build_unified_features_ton(raw.drop(columns=[c for c in ["label"] if c in raw]))
    X = X[ALL_UNIFIED_FEATURES]

    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

    # the exact serving pipeline: unified preprocessor + LightGBM
    pipe = Pipeline([
        ("preprocessor", build_unified_preprocessor()),
        ("model", LGBMClassifier(
            objective="binary", n_estimators=args.n_estimators,
            learning_rate=args.learning_rate, num_leaves=args.num_leaves,
            subsample=0.9, colsample_bytree=0.9, max_bin=255,
            class_weight="balanced", random_state=42, n_jobs=-1, verbose=-1,
        )),
    ])
    print(f"[train] fitting on {len(Xtr)} samples, {X.shape[1]} unified features...")
    pipe.fit(Xtr, ytr)

    proba = pipe.predict_proba(Xte)[:, 1]
    pred = (proba >= 0.5).astype(int)
    metrics = {
        "mode": tag,
        "accuracy": round(float(accuracy_score(yte, pred)), 4),
        "f1": round(float(f1_score(yte, pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(yte, proba)), 4),
        "n_train": int(len(Xtr)), "n_test": int(len(Xte)),
    }
    print("[train] metrics:", json.dumps(metrics, indent=2))

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, out)
    # write a sidecar so the provenance of the binary is never a mystery
    out.with_suffix(".meta.json").write_text(json.dumps({
        "produced_by": "scripts/train_example.py",
        "source": args.csv or "synthetic generator (DEMO)",
        "is_real_data": is_real,
        "feature_space": ALL_UNIFIED_FEATURES,
        "metrics": metrics,
    }, indent=2))
    print(f"[train] saved model -> {out}")
    print(f"[train] saved provenance -> {out.with_suffix('.meta.json')}")
    if not is_real:
        print("[train] NOTE: DEMO model trained on synthetic data — for pipeline "
              "wiring only, not for reporting any accuracy number.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
