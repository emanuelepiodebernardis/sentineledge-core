#!/usr/bin/env python3
"""
SentinelEdge — KAN export (.npz for KANDetector)
===============================================

Makes ``--detector kan`` runnable end-to-end from a clone. It rebuilds the
single-layer Chebyshev KAN (the binary classifier from
``IDS-KAN/src/kan_chebyshev.py``) on the **unified 10-feature space**, captures
the train-fit z-score, and writes the ``.npz`` that
``sentineledge.detection.KANDetector`` already knows how to load.

Provenance chain (identical to IDS-KAN's training / test-vector pipeline):
    raw flows -> build_unified_features_ton -> UNIFIED_NUMERIC_FEATURES
    -> split 80/20 (seed 42) -> StandardScaler(train) -> clip [-clip, clip]
    -> ChebyshevKANBinary(in_dim=10, x_min=-clip, x_max=+clip).fit(...)
    -> KANChebyshevParams(coeffs, x_min, x_max, feat_mean, feat_std, clip).save()

Faithfulness check
------------------
After saving, the script reloads the params through ``KANDetector`` and asserts
its decisions match the freshly trained KAN on the held-out set. If the saved
artefact ever diverges from the trained model, the export fails loudly rather
than shipping a silently-wrong detector.

Modes
-----
    python scripts/export_kan.py                      # synthetic DEMO kan
    python scripts/export_kan.py --csv data/ton.csv   # real kan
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
from sentineledge.detection import KANDetector, KANChebyshevParams


# --------------------------------------------------------------------------- #
# Faithful, compact ChebyshevKANBinary trainer (mirrors IDS-KAN)              #
# --------------------------------------------------------------------------- #

def _chebyshev_basis(x: np.ndarray, degree: int) -> np.ndarray:
    N = x.shape[0]
    T = np.empty((N, degree + 1), dtype=np.float64)
    T[:, 0] = 1.0
    if degree >= 1:
        T[:, 1] = x
    for n in range(2, degree + 1):
        T[:, n] = 2.0 * x * T[:, n - 1] - T[:, n - 2]
    return T


class _ChebyshevKANBinary:
    """Single-layer [in_dim -> 1] Chebyshev KAN with exact BCE gradient.

    Vendored faithfully from IDS-KAN/src/kan_chebyshev.py so the export does not
    depend on that repo being importable. Training only; serving lives in
    sentineledge.detection.KANDetector.
    """

    def __init__(self, in_dim, degree=8, x_min=-3.5, x_max=3.5, seed=0):
        self.in_dim, self.degree = in_dim, degree
        self.x_min, self.x_max = x_min, x_max
        rng = np.random.RandomState(seed)
        self.coeffs = rng.randn(in_dim, degree + 1) * 0.05

    def _norm(self, X):
        xn = 2.0 * (X - self.x_min) / (self.x_max - self.x_min) - 1.0
        return np.clip(xn, -1.0, 1.0)

    def _logits(self, X):
        Xn = self._norm(X)
        self._bases = [_chebyshev_basis(Xn[:, i], self.degree) for i in range(self.in_dim)]
        z = np.zeros(X.shape[0])
        for i in range(self.in_dim):
            z += self._bases[i] @ self.coeffs[i]
        return z

    @staticmethod
    def _sigmoid(z):
        return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))

    def fit(self, X, y, epochs=400, lr=0.3, l2=1e-4):
        y = y.astype(np.float64)
        pos = y.mean()
        w_pos, w_neg = 0.5 / max(pos, 1e-6), 0.5 / max(1 - pos, 1e-6)
        sw = np.where(y == 1, w_pos, w_neg)
        for _ in range(epochs):
            p = self._sigmoid(self._logits(X))
            g = sw * (p - y)
            for i in range(self.in_dim):
                grad_i = (self._bases[i] * g[:, None]).mean(0) + l2 * self.coeffs[i]
                self.coeffs[i] -= lr * grad_i

    def predict(self, X, thr=0.5):
        return (self._sigmoid(self._logits(X)) >= thr).astype(int)


def _make_synthetic_raw_ton(n=20000, seed=42):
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
        "proto": rng.choice(["tcp", "udp", "icmp"], n), "label": y,
    })


# --------------------------------------------------------------------------- #
# Export                                                                      #
# --------------------------------------------------------------------------- #

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Export a trained Chebyshev KAN to .npz")
    ap.add_argument("--csv", default=None, help="real TON_IoT CSV (omit for synthetic DEMO)")
    ap.add_argument("--out", default="data/kan_params.npz")
    ap.add_argument("--degree", type=int, default=8)
    ap.add_argument("--epochs", type=int, default=400)
    ap.add_argument("--clip", type=float, default=3.5)
    args = ap.parse_args(argv)

    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import f1_score, roc_auc_score

    if args.csv is None:
        _default = Path("data/train_test_network.csv")
        if _default.exists():
            args.csv = str(_default)
            print(f"[export-kan] auto-detected real dataset: {_default}")

    if args.csv:
        df = pd.read_csv(args.csv)
        y = df["label"].astype(int).to_numpy()
        is_real = True
    else:
        df = _make_synthetic_raw_ton()
        y = df["label"].to_numpy()
        is_real = False
    tag = "REAL" if is_real else "DEMO (synthetic)"

    # raw -> unified numeric features (the 10 the KAN consumes), thesis code
    Xnum = build_unified_features_ton(df)[UNIFIED_NUMERIC_FEATURES].to_numpy(np.float64)
    print(f"[export-kan] mode: {tag} | rows: {len(df)} | attack rate: {y.mean()*100:.1f}%")

    # same split + train-only scaler + clip as IDS-KAN
    Xtr_raw, Xte_raw, ytr, yte = train_test_split(
        Xnum, y, test_size=0.2, random_state=42, stratify=y)
    scaler = StandardScaler().fit(Xtr_raw)
    Xtr = np.clip(scaler.transform(Xtr_raw), -args.clip, args.clip)
    Xte = np.clip(scaler.transform(Xte_raw), -args.clip, args.clip)

    kan = _ChebyshevKANBinary(in_dim=Xnum.shape[1], degree=args.degree,
                              x_min=-args.clip, x_max=args.clip)
    print(f"[export-kan] training KAN [{Xnum.shape[1]}->1] degree={args.degree} "
          f"epochs={args.epochs} ...")
    kan.fit(Xtr, ytr, epochs=args.epochs)

    pk = kan.predict(Xte)
    print(f"[export-kan] trained KAN: F1={f1_score(yte, pk, zero_division=0):.4f} "
          f"AUC={roc_auc_score(yte, kan._sigmoid(kan._logits(Xte))):.4f}")

    # package params exactly as KANDetector expects (z-score from the scaler)
    params = KANChebyshevParams(
        coeffs=kan.coeffs, x_min=-args.clip, x_max=args.clip,
        feat_mean=scaler.mean_, feat_std=scaler.scale_, clip=args.clip,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    params.save(out)

    # -- faithfulness check: reloaded KANDetector must match the trained KAN -- #
    det = KANDetector.from_npz(out)
    # build a unified-feature DataFrame from the RAW test rows so the detector
    # applies its own z-score path (the real serving path), then compare.
    raw_te = build_unified_features_ton(df).iloc[
        train_test_split(np.arange(len(df)), test_size=0.2, random_state=42,
                         stratify=y)[1]]
    raw_te = raw_te[ALL_UNIFIED_FEATURES].reset_index(drop=True)
    det_dec = det.decision(raw_te)
    agree = float(np.mean(det_dec == pk))
    print(f"[export-kan] faithfulness: KANDetector vs trained KAN decision "
          f"agreement = {100*agree:.2f}%")
    if agree < 0.999:
        print("[export-kan] ERROR: saved detector diverges from trained KAN",
              file=sys.stderr)
        return 1

    out.with_suffix(".meta.json").write_text(json.dumps({
        "produced_by": "scripts/export_kan.py",
        "source": args.csv or "synthetic generator (DEMO)",
        "is_real_data": is_real,
        "model": "single-layer Chebyshev KAN (binary)",
        "degree": args.degree, "clip": args.clip,
        "feature_space": UNIFIED_NUMERIC_FEATURES,
        "faithfulness_agreement": round(agree, 5),
        "note": "Regenerate with: make export-kan  (or --csv <TON_IoT.csv>)",
    }, indent=2))
    print(f"[export-kan] saved -> {out}  (+ .meta.json)")
    if not is_real:
        print("[export-kan] NOTE: DEMO KAN trained on synthetic data — wiring only.")
    print("[export-kan] OK: `--detector kan --model {}` now runs end-to-end."
          .format(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
