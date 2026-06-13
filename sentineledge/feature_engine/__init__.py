"""
SentinelEdge — Feature Engine
=============================

Canonical, single source of truth for the unified 10-feature flow space.

This package *vendors* the thesis feature engineering
(`unified_features.py`, originally `section_310_unified_feature_engineering.py`
from the `iot-audit` repository) so that **training and serving share the exact
same feature definitions**. The whole point of the SentinelEdge pipeline is that
the features a model sees in production are computed by the *same* code that
produced the training matrix. Importing the constants and the
`build_unified_features_ton` function from here — and nowhere else — is what
makes train/serve parity verifiable rather than aspirational.

The 6 raw flow fields these 10 features derive from
---------------------------------------------------
    src_bytes, dst_bytes, src_pkts, dst_pkts, duration, proto

Every one of them is a plain bidirectional-flow counter, which is exactly why
the live `flow_builder` can reproduce them from raw packets.
"""

from .unified_features import (  # noqa: F401
    UNIFIED_NUMERIC_FEATURES,
    UNIFIED_CATEGORICAL_FEATURES,
    ALL_UNIFIED_FEATURES,
    build_unified_features_ton,
    build_unified_features_cic,
    build_unified_preprocessor,
    compute_distribution_shift,
)

# The minimal raw schema a flow record must provide to be lifted into the
# unified space via build_unified_features_ton(). The flow_builder emits exactly
# these columns.
RAW_TON_FLOW_FIELDS = [
    "src_bytes",
    "dst_bytes",
    "src_pkts",
    "dst_pkts",
    "duration",
    "proto",
]

__all__ = [
    "UNIFIED_NUMERIC_FEATURES",
    "UNIFIED_CATEGORICAL_FEATURES",
    "ALL_UNIFIED_FEATURES",
    "RAW_TON_FLOW_FIELDS",
    "build_unified_features_ton",
    "build_unified_features_cic",
    "build_unified_preprocessor",
    "compute_distribution_shift",
]
