"""
SentinelEdge — Explainability (gateway-side, NOT edge)
=====================================================

Important architectural point that both source plans blurred: **SHAP does not
run on the microcontroller.** TreeSHAP/KernelSHAP need the full model and far
more memory than an ESP32 has. The edge emits a classification + probability;
the *explanation* is computed where the full model lives — the gateway or an
offline analyst console. Saying otherwise would not survive a technical
interview.

This module produces, for a flow the gateway flagged, the SHAP attribution over
the 10 unified features, reusing the thesis's interpretability angle (the
MITM SHAP analysis in iot-audit). It returns plain dicts so the gateway can
attach a compact "why" to an event or a dashboard can render it.
"""

from __future__ import annotations

from typing import Dict, List, Optional

import numpy as np
import pandas as pd



class TreeExplainer:
    """Thin wrapper over shap.TreeExplainer for the thesis tree ensembles.

    Built lazily from a fitted tree model (the ``model`` step of a thesis
    pipeline). Only used on the gateway, where shap is an acceptable dependency.
    """

    def __init__(self, model, background: Optional[pd.DataFrame] = None):
        import shap
        self._explainer = shap.TreeExplainer(model)

    def explain(self, X: pd.DataFrame, top_k: int = 5) -> List[Dict[str, float]]:
        """Return, per row, the top-k features pushing toward 'attack'."""
        vals = self._explainer.shap_values(X)
        # binary tree models may return a list [class0, class1]; take attack.
        if isinstance(vals, list):
            vals = vals[-1]
        vals = np.asarray(vals)
        cols = list(X.columns)
        out: List[Dict[str, float]] = []
        for row in vals:
            order = np.argsort(-np.abs(row))[:top_k]
            out.append({cols[i]: float(row[i]) for i in order})
        return out


def contribution_summary(attribution: Dict[str, float]) -> str:
    """Render a one-line human explanation from a SHAP attribution dict."""
    parts = []
    for feat, val in sorted(attribution.items(), key=lambda kv: -abs(kv[1])):
        direction = "raises" if val > 0 else "lowers"
        parts.append(f"{feat} {direction} attack score")
    return "; ".join(parts)
