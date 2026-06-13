"""Gateway-side explainability (SHAP). Never runs on the edge."""
from .explain import TreeExplainer, contribution_summary  # noqa: F401
__all__ = ["TreeExplainer", "contribution_summary"]
