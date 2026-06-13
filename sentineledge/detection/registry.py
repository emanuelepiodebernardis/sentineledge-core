"""
SentinelEdge — Detection Engine
==============================

One interface over every classifier the project can deploy, so the gateway and
the parity harness do not care whether they are talking to LightGBM, a
DecisionTree, or the Chebyshev KAN. Each backend exposes the same three calls:

    predict_proba(X) -> (n,)  attack probability in [0, 1]
    decision(X, thr) -> (n,)  binary {0,1}
    label                     human-readable model name

``DetectionRegistry`` loads the *already trained* models shipped by the thesis
(the ``.joblib`` pipelines from ``iot-audit/models/`` and ``reports/``) and the
KAN from a saved coefficient file. Training lives upstream; this module is the
serving boundary.

Why a registry and not just "load LightGBM": the headline of the project is the
*comparison* across deployment channels (sklearn float, INT8 ensemble, KAN-LUT).
Keeping them behind one interface is what lets the benchmark and the gateway
swap backends with a config string instead of a code change.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Protocol

import numpy as np
import pandas as pd

from ..feature_engine import UNIFIED_NUMERIC_FEATURES


# --------------------------------------------------------------------------- #
# Backend protocol                                                            #
# --------------------------------------------------------------------------- #

class Detector(Protocol):
    label: str

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray: ...
    def decision(self, X: pd.DataFrame, thr: float = 0.5) -> np.ndarray: ...


# --------------------------------------------------------------------------- #
# sklearn / joblib backend (LightGBM, RF, XGBoost, LogReg, Tree, MLP)          #
# --------------------------------------------------------------------------- #

class SklearnDetector:
    """Wraps a thesis pipeline saved with joblib.

    The thesis pipelines are full ``Pipeline([preprocessor, model])`` objects,
    so they expect the *unified-feature* DataFrame (13 columns: 10 numeric + 3
    categorical) as input — exactly what ``build_unified_features_ton`` emits.
    """

    def __init__(self, pipeline, label: str):
        self._pipe = pipeline
        self.label = label

    @classmethod
    def from_joblib(cls, path: str | Path, label: Optional[str] = None) -> "SklearnDetector":
        import joblib
        path = Path(path)
        return cls(joblib.load(path), label or path.stem)

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        proba = self._pipe.predict_proba(X)
        # binary pipelines: take the positive (attack) column
        return np.asarray(proba)[:, -1] if proba.ndim == 2 else np.asarray(proba).ravel()

    def decision(self, X: pd.DataFrame, thr: float = 0.5) -> np.ndarray:
        return (self.predict_proba(X) >= thr).astype(int)


# --------------------------------------------------------------------------- #
# KAN backend (Chebyshev, single-layer) — vendored runtime                    #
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


@dataclass
class KANChebyshevParams:
    """Everything needed to evaluate a trained single-layer Chebyshev KAN.

    These are produced by IDS-KAN training (``src/kan_chebyshev.py``) and saved
    via :meth:`save`. The serving runtime here is a forward pass only — no
    training, no dependencies beyond NumPy — so it drops onto a gateway cleanly
    and mirrors what the MCU LUT approximates.
    """

    coeffs: np.ndarray   # (in_dim, degree+1)
    x_min: float
    x_max: float
    # z-score parameters of the 10 features, fit on the training set
    feat_mean: np.ndarray
    feat_std: np.ndarray
    clip: float = 3.5

    @property
    def in_dim(self) -> int:
        return self.coeffs.shape[0]

    @property
    def degree(self) -> int:
        return self.coeffs.shape[1] - 1

    def save(self, path: str | Path) -> None:
        np.savez(
            Path(path), coeffs=self.coeffs, x_min=self.x_min, x_max=self.x_max,
            feat_mean=self.feat_mean, feat_std=self.feat_std, clip=self.clip,
        )

    @classmethod
    def load(cls, path: str | Path) -> "KANChebyshevParams":
        d = np.load(Path(path))
        return cls(
            coeffs=d["coeffs"], x_min=float(d["x_min"]), x_max=float(d["x_max"]),
            feat_mean=d["feat_mean"], feat_std=d["feat_std"], clip=float(d["clip"]),
        )


class KANDetector:
    """Serving wrapper around a trained Chebyshev KAN.

    Input is the unified-feature DataFrame; the detector applies the stored
    z-score (the thesis fits it on train only) and clips to the Chebyshev domain
    before the forward pass — identical to ``ChebyshevKANBinary`` at inference.
    """

    label = "KAN Chebyshev"

    def __init__(self, params: KANChebyshevParams):
        self.p = params

    @classmethod
    def from_npz(cls, path: str | Path) -> "KANDetector":
        return cls(KANChebyshevParams.load(path))

    def _zscore(self, X: pd.DataFrame) -> np.ndarray:
        x = X[UNIFIED_NUMERIC_FEATURES].to_numpy(dtype=np.float64)
        x = (x - self.p.feat_mean) / np.where(self.p.feat_std < 1e-9, 1.0, self.p.feat_std)
        return np.clip(x, -self.p.clip, self.p.clip)

    def _logits(self, X: pd.DataFrame) -> np.ndarray:
        x = self._zscore(X)
        xn = np.clip(2.0 * (x - self.p.x_min) / (self.p.x_max - self.p.x_min) - 1.0,
                     -1.0, 1.0)
        z = np.zeros(x.shape[0])
        for i in range(self.p.in_dim):
            z += _chebyshev_basis(xn[:, i], self.p.degree) @ self.p.coeffs[i]
        return z

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        z = self._logits(X)
        return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))

    def decision(self, X: pd.DataFrame, thr: float = 0.5) -> np.ndarray:
        return (self.predict_proba(X) >= thr).astype(int)


# --------------------------------------------------------------------------- #
# Registry                                                                     #
# --------------------------------------------------------------------------- #

class DetectionRegistry:
    """Loads and serves whichever detector the deployment selects."""

    def __init__(self, detector: Detector):
        self.detector = detector

    @classmethod
    def load(cls, kind: str, path: str | Path) -> "DetectionRegistry":
        kind = kind.lower()
        if kind in ("sklearn", "joblib", "lightgbm", "rf", "xgboost", "logreg", "tree"):
            return cls(SklearnDetector.from_joblib(path, label=kind))
        if kind == "kan":
            return cls(KANDetector.from_npz(path))
        raise ValueError(f"unknown detector kind: {kind!r}")

    # convenience pass-throughs used by gateway + parity harness
    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        return self.detector.predict_proba(X)

    def decision(self, X: pd.DataFrame, thr: float = 0.5) -> np.ndarray:
        return self.detector.decision(X, thr)

    @property
    def label(self) -> str:
        return self.detector.label
