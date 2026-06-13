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


class MulticlassDetector(Protocol):
    """A detector that names the attack class, not just attack/normal.

    ``predict_proba`` returns an (n, C) matrix over ``class_names``; the gateway
    turns the argmax into a ``DetectionEvent.attack_class`` and lets the existing
    per-class ``severity``/``threat_score`` machinery do triage.
    """
    label: str
    class_names: list

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray: ...        # (n, C)
    def predict_class(self, X: pd.DataFrame) -> np.ndarray: ...        # (n,) str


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


class MulticlassSklearnDetector:
    """Wraps a multiclass thesis pipeline saved with joblib.

    Same input contract as :class:`SklearnDetector` (the unified-feature
    DataFrame). ``class_names`` comes straight from the fitted estimator's
    ``classes_``, so the label strings the gateway emits match the dataset's
    ``type`` column exactly.
    """

    def __init__(self, pipeline, label: str):
        self._pipe = pipeline
        self.label = label
        self.class_names = [str(c) for c in pipeline.classes_]

    @classmethod
    def from_joblib(cls, path: str | Path, label: Optional[str] = None) -> "MulticlassSklearnDetector":
        import joblib
        path = Path(path)
        return cls(joblib.load(path), label or path.stem)

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        return np.asarray(self._pipe.predict_proba(X))          # (n, C)

    def predict_class(self, X: pd.DataFrame) -> np.ndarray:
        idx = self.predict_proba(X).argmax(axis=1)
        return np.asarray(self.class_names, dtype=object)[idx]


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


@dataclass
class KANMulticlassParams:
    """Everything needed to evaluate a trained single-layer multiclass KAN.

    Produced by IDS-KAN's ``ChebyshevKANMulticlass`` (see
    ``src/kan_chebyshev_multiclass.py``); the serving runtime here is a forward
    pass + softmax only, mirroring what a multiclass LUT would approximate.
    """

    coeffs: np.ndarray          # (in_dim, C, degree+1)
    class_names: list           # length C, index == softmax column
    x_min: float
    x_max: float
    feat_mean: np.ndarray
    feat_std: np.ndarray
    clip: float = 3.5

    @property
    def in_dim(self) -> int:
        return self.coeffs.shape[0]

    @property
    def degree(self) -> int:
        return self.coeffs.shape[2] - 1

    def save(self, path: str | Path) -> None:
        np.savez(
            Path(path), coeffs=self.coeffs,
            class_names=np.asarray(self.class_names, dtype=object),
            x_min=self.x_min, x_max=self.x_max,
            feat_mean=self.feat_mean, feat_std=self.feat_std, clip=self.clip,
        )

    @classmethod
    def load(cls, path: str | Path) -> "KANMulticlassParams":
        d = np.load(Path(path), allow_pickle=True)
        return cls(
            coeffs=d["coeffs"], class_names=[str(c) for c in d["class_names"]],
            x_min=float(d["x_min"]), x_max=float(d["x_max"]),
            feat_mean=d["feat_mean"], feat_std=d["feat_std"], clip=float(d["clip"]),
        )


class KANMulticlassDetector:
    """Serving wrapper around a trained multiclass Chebyshev KAN."""

    label = "KAN Chebyshev (multiclass)"

    def __init__(self, params: KANMulticlassParams):
        self.p = params
        self.class_names = params.class_names

    @classmethod
    def from_npz(cls, path: str | Path) -> "KANMulticlassDetector":
        return cls(KANMulticlassParams.load(path))

    def _zscore(self, X: pd.DataFrame) -> np.ndarray:
        x = X[UNIFIED_NUMERIC_FEATURES].to_numpy(dtype=np.float64)
        x = (x - self.p.feat_mean) / np.where(self.p.feat_std < 1e-9, 1.0, self.p.feat_std)
        return np.clip(x, -self.p.clip, self.p.clip)

    def _logits(self, X: pd.DataFrame) -> np.ndarray:
        x = self._zscore(X)
        xn = np.clip(2.0 * (x - self.p.x_min) / (self.p.x_max - self.p.x_min) - 1.0,
                     -1.0, 1.0)
        z = np.zeros((x.shape[0], len(self.class_names)))
        for i in range(self.p.in_dim):
            z += _chebyshev_basis(xn[:, i], self.p.degree) @ self.p.coeffs[i].T
        return z

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        z = self._logits(X)
        z = z - z.max(axis=1, keepdims=True)
        e = np.exp(np.clip(z, -30, 30))
        return e / e.sum(axis=1, keepdims=True)

    def predict_class(self, X: pd.DataFrame) -> np.ndarray:
        idx = self._logits(X).argmax(axis=1)
        return np.asarray(self.class_names, dtype=object)[idx]


# --------------------------------------------------------------------------- #
# Registry                                                                     #
# --------------------------------------------------------------------------- #

class DetectionRegistry:
    """Loads and serves whichever detector the deployment selects.

    Binary by default. ``load_multiclass`` switches the registry into multiclass
    mode (``is_multiclass`` True), exposing ``class_names`` / ``predict_class``
    and an attack-vs-normal ``p_attack`` derived as ``1 - P(normal)`` so the
    existing threshold/threat-score path still works.
    """

    def __init__(self, detector, multiclass: bool = False):
        self.detector = detector
        self.is_multiclass = multiclass

    @classmethod
    def load(cls, kind: str, path: str | Path) -> "DetectionRegistry":
        kind = kind.lower()
        if kind in ("sklearn", "joblib", "lightgbm", "rf", "xgboost", "logreg", "tree"):
            return cls(SklearnDetector.from_joblib(path, label=kind))
        if kind == "kan":
            return cls(KANDetector.from_npz(path))
        raise ValueError(f"unknown detector kind: {kind!r}")

    @classmethod
    def load_multiclass(cls, kind: str, path: str | Path) -> "DetectionRegistry":
        kind = kind.lower()
        if kind in ("sklearn", "joblib", "lightgbm", "rf", "xgboost", "logreg", "tree"):
            return cls(MulticlassSklearnDetector.from_joblib(path, label=f"{kind}-mc"),
                       multiclass=True)
        if kind == "kan":
            return cls(KANMulticlassDetector.from_npz(path), multiclass=True)
        raise ValueError(f"unknown multiclass detector kind: {kind!r}")

    # ---- multiclass surface ------------------------------------------- #
    @property
    def class_names(self) -> list:
        return list(getattr(self.detector, "class_names", []))

    def predict_class(self, X: pd.DataFrame) -> np.ndarray:
        return self.detector.predict_class(X)

    def predict_proba_mc(self, X: pd.DataFrame) -> np.ndarray:
        """Full (n, C) class-probability matrix (multiclass detectors only)."""
        return self.detector.predict_proba(X)

    def p_attack(self, X: pd.DataFrame) -> np.ndarray:
        """Attack probability (1 - P(normal)) for the multiclass path."""
        proba = self.detector.predict_proba(X)
        names = [c.lower() for c in self.class_names]
        if "normal" in names:
            return 1.0 - proba[:, names.index("normal")]
        return proba.max(axis=1)

    # convenience pass-throughs used by gateway + parity harness (binary)
    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        return self.detector.predict_proba(X)

    def decision(self, X: pd.DataFrame, thr: float = 0.5) -> np.ndarray:
        return self.detector.decision(X, thr)

    @property
    def label(self) -> str:
        return self.detector.label
