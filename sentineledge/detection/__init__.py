"""Detection engine: one interface over sklearn pipelines and the KAN."""
from .registry import (  # noqa: F401
    DetectionRegistry, SklearnDetector, KANDetector,
    KANChebyshevParams, Detector,
)
__all__ = ["DetectionRegistry", "SklearnDetector", "KANDetector",
           "KANChebyshevParams", "Detector"]
