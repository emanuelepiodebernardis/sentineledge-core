"""
SentinelEdge — MLOps / Drift Detection
=====================================

In production the IDS has no labels, so "training distribution vs production
distribution" can only be answered on the *inputs*. This module monitors the
10 unified features for covariate shift using two standard, label-free tests:

* **PSI (Population Stability Index)** per feature — the industry default for
  tabular monitoring. Rules of thumb: < 0.1 stable, 0.1-0.25 moderate shift,
  > 0.25 significant shift.
* **KS (two-sample Kolmogorov-Smirnov)** per feature — distribution-shape test
  with a p-value, complementary to PSI's binned view.

The reference window is the training feature matrix (saved once at deploy time);
the current window is a rolling buffer of recently observed flows. The thesis
already characterised TON_IoT → CIC-IoT shift on these exact features
(``compute_distribution_shift``), which makes that pair a ready-made, *labelled*
worked example of what a real drift alarm looks like — used in the tests and in
docs/feature_parity.md.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

import numpy as np
import pandas as pd

from ..feature_engine import UNIFIED_NUMERIC_FEATURES


# --------------------------------------------------------------------------- #
# PSI                                                                         #
# --------------------------------------------------------------------------- #

def population_stability_index(
    reference: np.ndarray, current: np.ndarray, bins: int = 10, eps: float = 1e-6
) -> float:
    """PSI between a reference and a current sample of one feature.

    Bin edges are quantiles of the *reference* (equal-frequency binning), which
    is the standard construction and avoids empty reference bins.
    """
    ref = np.asarray(reference, dtype=float)
    cur = np.asarray(current, dtype=float)
    if ref.size == 0 or cur.size == 0:
        return float("nan")

    quantiles = np.linspace(0, 1, bins + 1)
    edges = np.unique(np.quantile(ref, quantiles))
    if edges.size < 2:                      # degenerate (constant feature)
        return 0.0
    edges[0], edges[-1] = -np.inf, np.inf

    ref_hist = np.histogram(ref, bins=edges)[0] / ref.size
    cur_hist = np.histogram(cur, bins=edges)[0] / cur.size
    ref_hist = np.clip(ref_hist, eps, None)
    cur_hist = np.clip(cur_hist, eps, None)
    return float(np.sum((cur_hist - ref_hist) * np.log(cur_hist / ref_hist)))


# --------------------------------------------------------------------------- #
# Report                                                                      #
# --------------------------------------------------------------------------- #

@dataclass
class DriftReport:
    psi: Dict[str, float]
    ks_stat: Dict[str, float]
    ks_pvalue: Dict[str, float]
    n_reference: int
    n_current: int

    def flagged(self, psi_threshold: float = 0.25, ks_alpha: float = 0.01) -> List[str]:
        """Features whose shift exceeds thresholds on either test."""
        out = []
        for f in self.psi:
            psi_bad = self.psi.get(f, 0.0) >= psi_threshold
            ks_bad = self.ks_pvalue.get(f, 1.0) < ks_alpha
            if psi_bad or ks_bad:
                out.append(f)
        return out

    def summary(self, psi_threshold: float = 0.25) -> str:
        lines = [f"Drift report (ref={self.n_reference}, cur={self.n_current})",
                 f"{'feature':<18}{'PSI':>10}{'KS':>10}{'KS p':>12}"]
        for f in self.psi:
            mark = "  <-- shift" if self.psi[f] >= psi_threshold else ""
            lines.append(
                f"{f:<18}{self.psi[f]:>10.4f}{self.ks_stat[f]:>10.4f}"
                f"{self.ks_pvalue[f]:>12.2e}{mark}")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Detector                                                                    #
# --------------------------------------------------------------------------- #

class DriftDetector:
    """Compares a rolling window of production features to a fixed reference."""

    def __init__(self, reference: pd.DataFrame, window_size: int = 5000):
        self.reference = reference[UNIFIED_NUMERIC_FEATURES].copy()
        self.window_size = window_size
        self._buf: List[pd.DataFrame] = []
        self._buf_n = 0

    def observe(self, features: pd.DataFrame) -> None:
        """Add freshly classified flows to the rolling production window."""
        f = features[UNIFIED_NUMERIC_FEATURES]
        self._buf.append(f)
        self._buf_n += len(f)
        while self._buf_n > self.window_size and len(self._buf) > 1:
            self._buf_n -= len(self._buf.pop(0))

    def report(self) -> DriftReport:
        from scipy.stats import ks_2samp
        current = pd.concat(self._buf, ignore_index=True) if self._buf else pd.DataFrame()
        psi, ks_s, ks_p = {}, {}, {}
        for f in UNIFIED_NUMERIC_FEATURES:
            ref = self.reference[f].to_numpy()
            cur = current[f].to_numpy() if f in current else np.array([])
            psi[f] = population_stability_index(ref, cur)
            if cur.size and ref.size:
                stat, p = ks_2samp(ref, cur)
                ks_s[f], ks_p[f] = float(stat), float(p)
            else:
                ks_s[f], ks_p[f] = float("nan"), float("nan")
        return DriftReport(psi, ks_s, ks_p, len(self.reference),
                           int(current.shape[0]) if len(current) else 0)


def drift_between(reference: pd.DataFrame, current: pd.DataFrame) -> DriftReport:
    """One-shot drift report between two feature frames (no rolling buffer)."""
    det = DriftDetector(reference, window_size=len(current) + 1)
    det.observe(current)
    return det.report()
