#!/usr/bin/env python3
"""
SentinelEdge — multiclass KAN export (.npz for KANMulticlassDetector)
====================================================================

Makes ``--detector kan --multiclass`` runnable end-to-end from a clone. It
rebuilds the single-layer multiclass Chebyshev KAN (from
``IDS-KAN/src/kan_chebyshev_multiclass.py``) on the **unified 10-feature space**,
captures the train-fit z-score, and writes the ``.npz`` that
``sentineledge.detection.KANMulticlassDetector`` loads.

Provenance chain (same shape as the binary export):
    raw flows -> build_unified_features_ton -> UNIFIED_NUMERIC_FEATURES
    -> split 80/20 (seed 42) -> StandardScaler(train) -> clip
    -> ChebyshevKANMulticlass(in_dim=10, C).fit(...)
    -> KANMulticlassParams(coeffs, class_names, ...).save()

Faithfulness check: the reloaded ``KANMulticlassDetector`` must reproduce the
trained KAN's predicted class on the held-out set, or the export fails loudly.

Usage
-----
    python scripts/export_kan_multiclass.py                   # synthetic DEMO
    python scripts/export_kan_multiclass.py --csv data/ton.csv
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
    build_unified_features_ton, UNIFIED_NUMERIC_FEATURES, ALL_UNIFIED_FEATURES,
)
from sentineledge.detection import KANMulticlassDetector, KANMulticlassParams


def _chebyshev_basis(x, degree):
    N = x.shape[0]
    T = np.empty((N, degree + 1), dtype=np.float64)
    T[:, 0] = 1.0
    if degree >= 1:
        T[:, 1] = x
    for n in range(2, degree + 1):
        T[:, n] = 2.0 * x * T[:, n - 1] - T[:, n - 2]
    return T


class _ChebyshevKANMulticlass:
    """Single-layer [in_dim -> C] Chebyshev KAN, softmax head.

    Vendored faithfully from IDS-KAN/src/kan_chebyshev_multiclass.py so the
    export is self-contained. Training only; serving lives in
    sentineledge.detection.KANMulticlassDetector.
    """

    def __init__(self, in_dim, n_classes, degree=8, x_min=-3.5, x_max=3.5, seed=0):
        self.in_dim, self.C, self.degree = in_dim, n_classes, degree
        self.x_min, self.x_max = x_min, x_max
        rng = np.random.RandomState(seed)
        self.coeffs = rng.randn(in_dim, n_classes, degree + 1) * 0.05

    def _norm(self, X):
        return np.clip(2.0 * (X - self.x_min) / (self.x_max - self.x_min) - 1.0, -1.0, 1.0)

    def _logits(self, X):
        Xn = self._norm(X)
        self._bases = [_chebyshev_basis(Xn[:, i], self.degree) for i in range(self.in_dim)]
        Z = np.zeros((X.shape[0], self.C))
        for i in range(self.in_dim):
            Z += self._bases[i] @ self.coeffs[i].T
        return Z

    @staticmethod
    def _softmax(Z):
        Z = Z - Z.max(axis=1, keepdims=True)
        e = np.exp(np.clip(Z, -30, 30))
        return e / e.sum(axis=1, keepdims=True)

    def fit(self, X, y, epochs=300, lr=0.3, l2=1e-4):
        N = X.shape[0]
        Y = np.zeros((N, self.C)); Y[np.arange(N), y] = 1.0
        counts = np.bincount(y, minlength=self.C).astype(np.float64)
        sw = (N / (self.C * np.maximum(counts, 1)))[y]
        sw_sum = sw.sum()
        for _ in range(epochs):
            P = self._softmax(self._logits(X))
            G = (sw[:, None] * (P - Y)) / sw_sum
            for i in range(self.in_dim):
                grad_i = (self._bases[i].T @ G).T + l2 * self.coeffs[i]
                self.coeffs[i] -= lr * grad_i

    def predict(self, X):
        return np.argmax(self._logits(X), axis=1)


def _make_synthetic_raw_mc(n=24000, seed=42):
    rng = np.random.RandomState(seed)
    classes = np.array(["normal", "scanning", "dos", "ddos"])
    y = rng.randint(0, 4, n)
    prof = {0: (2, 3000, 2, 3000, 1, 80, 1, 80, 12, 0.01),
            1: (1.2, 600, 1.1, 200, 1, 12, 1, 4, 0.5, 0.005),
            2: (3, 9000, 1.2, 1200, 50, 300, 1, 30, 2, 0.01),
            3: (2, 14000, 1.0, 400, 80, 400, 1, 10, 1, 0.005)}
    src = np.zeros(n); dst = np.zeros(n); spk = np.zeros(n, int)
    dpk = np.zeros(n, int); dur = np.zeros(n)
    for c, p in prof.items():
        m = y == c; k = int(m.sum())
        src[m] = rng.gamma(p[0], p[1], k); dst[m] = rng.gamma(p[2], p[3], k)
        spk[m] = rng.randint(p[4], p[5] + 1, k); dpk[m] = rng.randint(p[6], p[7] + 1, k)
        dur[m] = rng.rand(k) * p[8] + p[9]
    raw = pd.DataFrame({"src_bytes": src.astype(int), "dst_bytes": dst.astype(int),
                        "src_pkts": spk, "dst_pkts": dpk, "duration": dur,
                        "proto": rng.choice(["tcp", "udp", "icmp"], n)})
    return raw, classes[y]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Export a multiclass Chebyshev KAN to .npz")
    ap.add_argument("--csv", default=None)
    ap.add_argument("--out", default="data/kan_multiclass_params.npz")
    ap.add_argument("--degree", type=int, default=8)
    ap.add_argument("--epochs", type=int, default=300)
    ap.add_argument("--clip", type=float, default=3.5)
    args = ap.parse_args(argv)

    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import f1_score, accuracy_score

    if args.csv is None:
        _default = Path("data/train_test_network.csv")
        if _default.exists():
            args.csv = str(_default)
            print(f"[export-kan-mc] auto-detected real dataset: {_default}")

    if args.csv:
        df = pd.read_csv(args.csv)
        if "type" not in df.columns:
            raise SystemExit("error: multiclass KAN export needs a `type` column")
        y_str = df["type"].astype(str).to_numpy()
        is_real = True
    else:
        df, y_str = _make_synthetic_raw_mc()
        is_real = False
    tag = "REAL" if is_real else "DEMO (synthetic)"

    classes = sorted(np.unique(y_str).tolist())
    cls_to_idx = {c: i for i, c in enumerate(classes)}
    y = np.array([cls_to_idx[c] for c in y_str])

    Xnum = build_unified_features_ton(
        df.drop(columns=[c for c in ["label", "type"] if c in df])
    )[UNIFIED_NUMERIC_FEATURES].to_numpy(np.float64)
    print(f"[export-kan-mc] mode: {tag} | rows: {len(df)} | classes: {len(classes)}")

    idx = np.arange(len(df))
    Xtr_raw, Xte_raw, ytr, yte, _, ite = train_test_split(
        Xnum, y, idx, test_size=0.2, random_state=42, stratify=y)
    scaler = StandardScaler().fit(Xtr_raw)
    Xtr = np.clip(scaler.transform(Xtr_raw), -args.clip, args.clip)
    Xte = np.clip(scaler.transform(Xte_raw), -args.clip, args.clip)

    kan = _ChebyshevKANMulticlass(in_dim=Xnum.shape[1], n_classes=len(classes),
                                  degree=args.degree, x_min=-args.clip, x_max=args.clip)
    print(f"[export-kan-mc] training KAN [{Xnum.shape[1]}->{len(classes)}] "
          f"degree={args.degree} epochs={args.epochs} ...")
    kan.fit(Xtr, ytr, epochs=args.epochs)

    pk = kan.predict(Xte)
    print(f"[export-kan-mc] trained KAN: acc={accuracy_score(yte, pk):.4f} "
          f"macro-F1={f1_score(yte, pk, average='macro', zero_division=0):.4f}")

    params = KANMulticlassParams(
        coeffs=kan.coeffs, class_names=classes, x_min=-args.clip, x_max=args.clip,
        feat_mean=scaler.mean_, feat_std=scaler.scale_, clip=args.clip,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    params.save(out)

    # faithfulness: reloaded detector must reproduce the trained KAN's classes
    det = KANMulticlassDetector.from_npz(out)
    raw_te = build_unified_features_ton(
        df.drop(columns=[c for c in ["label", "type"] if c in df])
    ).iloc[ite][ALL_UNIFIED_FEATURES].reset_index(drop=True)
    det_cls = det.predict_class(raw_te)
    trained_cls = np.array(classes, dtype=object)[pk]
    agree = float(np.mean(det_cls == trained_cls))
    print(f"[export-kan-mc] faithfulness: detector vs trained KAN class "
          f"agreement = {100*agree:.2f}%")
    if agree < 0.999:
        print("[export-kan-mc] ERROR: saved detector diverges from trained KAN",
              file=sys.stderr)
        return 1

    out.with_suffix(".meta.json").write_text(json.dumps({
        "produced_by": "scripts/export_kan_multiclass.py",
        "source": args.csv or "synthetic generator (DEMO)",
        "is_real_data": is_real,
        "model": "single-layer Chebyshev KAN (multiclass)",
        "classes": classes, "degree": args.degree, "clip": args.clip,
        "feature_space": UNIFIED_NUMERIC_FEATURES,
        "faithfulness_agreement": round(agree, 5),
    }, indent=2))
    print(f"[export-kan-mc] saved -> {out}  (+ .meta.json)")
    print(f"[export-kan-mc] run: --detector kan --multiclass --model {out}")
    if not is_real:
        print("[export-kan-mc] NOTE: DEMO KAN on synthetic data — wiring only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
