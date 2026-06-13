"""Test suite for SentinelEdge core. Runs without hardware, Zeek, or a broker."""

import numpy as np
import pandas as pd
import pytest

from sentineledge.flow_builder import (
    FlowBuilder, FlowBuilderConfig, PacketMeta, raw_records_to_unified,
    synthetic_parity,
)
from sentineledge.feature_engine import (
    UNIFIED_NUMERIC_FEATURES, ALL_UNIFIED_FEATURES, build_unified_features_ton,
)
from sentineledge.events import DetectionEvent, threat_score, severity_of
from sentineledge.mlops import drift_between, population_stability_index


# --------------------------------------------------------------------------- #
# Flow builder + parity                                                       #
# --------------------------------------------------------------------------- #

def test_synthetic_parity_is_exact():
    rep = synthetic_parity(seed=7, n_flows=300)
    assert rep.n_zeek_flows == rep.n_builder_flows == rep.n_matched
    assert max(rep.per_field_rel_error.values()) < 1e-9
    assert max(rep.feature_max_abs_diff.values()) < 1e-9


def test_originator_is_first_packet_sender():
    b = FlowBuilder(FlowBuilderConfig())
    # A sends first -> A is originator -> its bytes are src_bytes
    b.add(PacketMeta(ts=0.0, proto=6, src_ip="1.1.1.1", dst_ip="2.2.2.2",
                     src_port=5000, dst_port=80, n_bytes=100))
    b.add(PacketMeta(ts=0.1, proto=6, src_ip="2.2.2.2", dst_ip="1.1.1.1",
                     src_port=80, dst_port=5000, n_bytes=900))
    rec = b.flush()[0]
    assert rec["src_bytes"] == 100 and rec["dst_bytes"] == 900
    assert rec["src_pkts"] == 1 and rec["dst_pkts"] == 1
    assert rec["proto"] == "tcp"


def test_tcp_rst_closes_flow_immediately():
    from sentineledge.flow_builder.builder import TCP_RST
    b = FlowBuilder(FlowBuilderConfig())
    out = b.add(PacketMeta(ts=0.0, proto=6, src_ip="1.1.1.1", dst_ip="2.2.2.2",
                           src_port=5000, dst_port=80, n_bytes=40))
    assert out == []
    out = b.add(PacketMeta(ts=0.5, proto=6, src_ip="2.2.2.2", dst_ip="1.1.1.1",
                           src_port=80, dst_port=5000, n_bytes=40, tcp_flags=TCP_RST))
    assert len(out) == 1  # RST emitted the flow


def test_idle_timeout_expires_flow():
    b = FlowBuilder(FlowBuilderConfig(idle_timeout=10.0))
    b.add(PacketMeta(ts=0.0, proto=17, src_ip="1.1.1.1", dst_ip="2.2.2.2",
                     src_port=5000, dst_port=53, n_bytes=40))
    # a much later packet on a different flow triggers GC of the idle one
    emitted = b.add(PacketMeta(ts=100.0, proto=17, src_ip="3.3.3.3",
                               dst_ip="4.4.4.4", src_port=5001, dst_port=53,
                               n_bytes=40))
    assert any(r["src_pkts"] == 1 for r in emitted)


def test_raw_to_unified_shape_and_columns():
    recs = [{"src_bytes": 500, "dst_bytes": 200, "src_pkts": 5, "dst_pkts": 3,
             "duration": 1.2, "proto": "tcp"}]
    feats = raw_records_to_unified(recs)
    assert list(feats.columns) == ALL_UNIFIED_FEATURES
    assert len(feats) == 1
    assert not feats[UNIFIED_NUMERIC_FEATURES].isnull().any().any()


# --------------------------------------------------------------------------- #
# Events                                                                      #
# --------------------------------------------------------------------------- #

def test_event_sign_and_verify_roundtrip():
    key = b"shared-secret-key"
    ev = DetectionEvent(node_id="edge-1", flow_key="tcp:x", proto="tcp",
                        p_attack=0.9).sign(key)
    assert ev.verify(key)
    # tamper -> verification fails
    ev2 = DetectionEvent.from_json(ev.to_json())
    ev2.p_attack = 0.1
    assert not ev2.verify(key)


def test_event_rejects_wrong_key():
    ev = DetectionEvent(node_id="e", flow_key="k", proto="udp",
                        p_attack=0.5).sign(b"key-a")
    assert not ev.verify(b"key-b")


def test_threat_score_monotonic_in_severity():
    assert threat_score(0.9, "ransomware") > threat_score(0.9, "scanning")
    assert threat_score(1.0, "ddos") <= 100
    assert threat_score(0.0, "ddos") == 0
    assert severity_of("ransomware") >= severity_of("scan")


# --------------------------------------------------------------------------- #
# Drift                                                                       #
# --------------------------------------------------------------------------- #

def test_psi_zero_for_identical_distributions():
    x = np.random.RandomState(0).randn(5000)
    assert population_stability_index(x, x) < 1e-6


def test_psi_large_for_shifted_distributions():
    rng = np.random.RandomState(0)
    ref = rng.randn(5000)
    cur = rng.randn(5000) + 3.0
    assert population_stability_index(ref, cur) > 0.25


def test_drift_flags_shifted_feature():
    rng = np.random.RandomState(1)
    ref_raw = pd.DataFrame({
        "src_bytes": rng.randint(0, 1000, 2000),
        "dst_bytes": rng.randint(0, 1000, 2000),
        "src_pkts": rng.randint(1, 50, 2000),
        "dst_pkts": rng.randint(1, 50, 2000),
        "duration": rng.rand(2000) * 5,
        "proto": rng.choice(["tcp", "udp"], 2000),
    })
    ref = build_unified_features_ton(ref_raw)
    # shift the byte volume hard in "production"
    cur_raw = ref_raw.copy()
    cur_raw["src_bytes"] = cur_raw["src_bytes"] + 50000
    cur = build_unified_features_ton(cur_raw)
    rep = drift_between(ref, cur)
    assert "bytes_total" in rep.flagged() or "bytes_src" in rep.flagged()


# --------------------------------------------------------------------------- #
# KAN detector save / load round-trip                                          #
# --------------------------------------------------------------------------- #

def test_kan_params_save_load_roundtrip(tmp_path):
    from sentineledge.detection import KANChebyshevParams, KANDetector
    rng = np.random.RandomState(0)
    params = KANChebyshevParams(
        coeffs=rng.randn(10, 9) * 0.1, x_min=-3.5, x_max=3.5,
        feat_mean=rng.randn(10), feat_std=np.abs(rng.randn(10)) + 0.5, clip=3.5,
    )
    p = tmp_path / "kan.npz"
    params.save(p)
    det = KANDetector.from_npz(p)

    # deterministic: same input -> same decision across reloads
    recs = [{"src_bytes": 800, "dst_bytes": 100, "src_pkts": 9, "dst_pkts": 2,
             "duration": 0.4, "proto": "tcp"}]
    feats = raw_records_to_unified(recs)
    d1 = det.decision(feats)
    d2 = KANDetector.from_npz(p).decision(feats)
    assert np.array_equal(d1, d2)
    assert det.predict_proba(feats).shape == (1,)
    assert det.in_dim if hasattr(det, "in_dim") else det.p.in_dim == 10


# --------------------------------------------------------------------------- #
# A.2 — edge/gateway feature-order contract                                    #
# --------------------------------------------------------------------------- #

def test_edge_feature_order_matches_python():
    """The committed C header must list the 10 features in the SAME order as
    UNIFIED_NUMERIC_FEATURES. Guards against silent train/serve skew on the MCU.
    Regenerate with: python scripts/gen_feature_order.py
    """
    import re
    from pathlib import Path
    header = Path(__file__).resolve().parents[1] / "edge" / "feature_order.h"
    assert header.exists(), "run scripts/gen_feature_order.py to generate the header"
    text = header.read_text()
    block = text.split("SE_FEATURE_NAMES")[1]
    names = re.findall(r'"([a-z_]+)"', block)
    assert names == list(UNIFIED_NUMERIC_FEATURES), (
        "edge/feature_order.h is out of sync with UNIFIED_NUMERIC_FEATURES; "
        "regenerate with scripts/gen_feature_order.py"
    )


# --------------------------------------------------------------------------- #
# A.3 — exact key-based parity alignment against a Zeek-style conn.log          #
# --------------------------------------------------------------------------- #

def test_parity_key_join_against_zeek_log(tmp_path):
    """Exercise the real parity path: parse a Zeek conn.log, align on flow_key
    against builder output, with flows deliberately emitted out of order to
    prove the join is order-independent.
    """
    from sentineledge.flow_builder.builder import FlowBuilder, FlowBuilderConfig, PacketMeta
    from sentineledge.flow_builder.parity import parse_zeek_conn_log, _compare

    # two TCP flows; build them with the FlowBuilder
    b = FlowBuilder(FlowBuilderConfig(idle_timeout=5.0))
    recs = []
    # flow 1: 1.1.1.1:5000 -> 2.2.2.2:80
    recs += b.add(PacketMeta(ts=0.0, proto=6, src_ip="1.1.1.1", dst_ip="2.2.2.2",
                             src_port=5000, dst_port=80, n_bytes=100))
    recs += b.add(PacketMeta(ts=0.5, proto=6, src_ip="2.2.2.2", dst_ip="1.1.1.1",
                             src_port=80, dst_port=5000, n_bytes=500))
    # flow 2: 3.3.3.3:6000 -> 4.4.4.4:443
    recs += b.add(PacketMeta(ts=100.0, proto=6, src_ip="3.3.3.3", dst_ip="4.4.4.4",
                             src_port=6000, dst_port=443, n_bytes=200))
    recs += b.flush()
    assert len(recs) == 2

    # matching Zeek conn.log, rows in the OPPOSITE order to the builder output
    log = tmp_path / "conn.log"
    log.write_text(
        "#fields\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
        "duration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\n"
        "3.3.3.3\t6000\t4.4.4.4\t443\ttcp\t0.0\t200\t0\t1\t0\n"
        "1.1.1.1\t5000\t2.2.2.2\t80\ttcp\t0.5\t100\t500\t1\t1\n"
    )
    zeek = parse_zeek_conn_log(str(log))
    rep = _compare(zeek, pd.DataFrame(recs), None)
    # both flows matched by key despite the order mismatch, raw fields exact
    assert rep.n_matched == 2
    assert max(rep.per_field_rel_error.values()) < 1e-9


# --------------------------------------------------------------------------- #
# Real-pcap parity path (scapy) — guards the live-capture pipeline             #
# --------------------------------------------------------------------------- #

def test_real_pcap_parity_path(tmp_path):
    """Write a REAL pcap with scapy, build a matching Zeek conn.log, and run the
    full parity_against_zeek path. Guards the exact pipeline a live capture
    feeds: iter_pcap -> FlowBuilder -> exact 5-tuple alignment vs Zeek.
    Skipped where scapy is unavailable (e.g. minimal CI).
    """
    pytest.importorskip("scapy")
    import sys, importlib.util
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "make_sample_capture", root / "scripts" / "make_sample_capture.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["make_sample_capture"] = mod
    spec.loader.exec_module(mod)

    pcap = tmp_path / "s.pcap"
    conn = tmp_path / "s_conn.log"
    mod.build_pcap(str(pcap))
    mod.build_conn_log(str(conn))

    from sentineledge.flow_builder.parity import parity_against_zeek
    from sentineledge.flow_builder.builder import FlowBuilderConfig, ByteAccounting
    rep = parity_against_zeek(
        str(pcap), str(conn),
        config=FlowBuilderConfig(idle_timeout=30.0, byte_accounting=ByteAccounting.L4_PAYLOAD),
    )
    assert rep.n_zeek_flows == 3
    assert rep.n_matched == 3
    assert max(rep.per_field_rel_error.values()) < 1e-6


def test_real_pcap_parity_with_kan_backend(tmp_path):
    """Same real-pcap parity path, but driving the decision_fn with a KAN
    detector — guards that the KAN serving path works on real-capture flows too.
    """
    pytest.importorskip("scapy")
    import sys, importlib.util
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "make_sample_capture", root / "scripts" / "make_sample_capture.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["make_sample_capture"] = mod
    spec.loader.exec_module(mod)
    pcap = tmp_path / "s.pcap"; conn = tmp_path / "s_conn.log"
    mod.build_pcap(str(pcap)); mod.build_conn_log(str(conn))

    from sentineledge.detection import KANChebyshevParams, KANDetector
    rng = np.random.RandomState(0)
    params = KANChebyshevParams(
        coeffs=rng.randn(10, 9) * 0.1, x_min=-3.5, x_max=3.5,
        feat_mean=rng.randn(10), feat_std=np.abs(rng.randn(10)) + 0.5, clip=3.5)
    det = KANDetector(params)

    from sentineledge.flow_builder.parity import parity_against_zeek
    from sentineledge.flow_builder.builder import FlowBuilderConfig, ByteAccounting
    rep = parity_against_zeek(
        str(pcap), str(conn),
        config=FlowBuilderConfig(idle_timeout=30.0, byte_accounting=ByteAccounting.L4_PAYLOAD),
        decision_fn=det.decision)
    assert rep.n_matched == 3
    assert rep.decision_agreement is not None  # KAN produced decisions on both sides
    assert max(rep.per_field_rel_error.values()) < 1e-6


# --------------------------------------------------------------------------- #
# V2 — multiclass detection (named attack class + per-class severity)          #
# --------------------------------------------------------------------------- #

def test_kan_multiclass_params_roundtrip(tmp_path):
    from sentineledge.detection import KANMulticlassParams, KANMulticlassDetector
    rng = np.random.RandomState(0)
    classes = ["normal", "scanning", "dos", "ddos"]
    params = KANMulticlassParams(
        coeffs=rng.randn(10, len(classes), 9) * 0.1, class_names=classes,
        x_min=-3.5, x_max=3.5,
        feat_mean=rng.randn(10), feat_std=np.abs(rng.randn(10)) + 0.5, clip=3.5,
    )
    p = tmp_path / "kan_mc.npz"
    params.save(p)
    det = KANMulticlassDetector.from_npz(p)

    assert det.class_names == classes
    recs = [{"src_bytes": 14000, "dst_bytes": 400, "src_pkts": 300, "dst_pkts": 5,
             "duration": 0.5, "proto": "tcp"},
            {"src_bytes": 3000, "dst_bytes": 3000, "src_pkts": 40, "dst_pkts": 40,
             "duration": 8.0, "proto": "udp"}]
    feats = raw_records_to_unified(recs)
    proba = det.predict_proba(feats)
    assert proba.shape == (2, 4)
    assert np.allclose(proba.sum(axis=1), 1.0)           # softmax rows sum to 1
    cls = det.predict_class(feats)
    assert set(cls).issubset(set(classes))
    # deterministic across reloads
    assert np.array_equal(cls, KANMulticlassDetector.from_npz(p).predict_class(feats))


def _tiny_multiclass_pipeline():
    """Small, fast multiclass pipeline (no lightgbm) for serving-path tests."""
    from sklearn.pipeline import Pipeline
    from sklearn.tree import DecisionTreeClassifier
    from sentineledge.feature_engine import (
        build_unified_features_ton, build_unified_preprocessor, ALL_UNIFIED_FEATURES,
    )
    rng = np.random.RandomState(1)
    n = 1600
    y = np.array(["normal", "scanning", "dos", "ddos"])[rng.randint(0, 4, n)]
    prof = {"normal": (3000, 3000, 40, 40, 8.0), "scanning": (600, 200, 8, 3, 0.4),
            "dos": (9000, 1200, 200, 20, 1.5), "ddos": (14000, 400, 300, 5, 0.5)}
    rows = []
    for c in y:
        sb, db, sp, dp, du = prof[c]
        rows.append({"src_bytes": int(sb * (0.6 + rng.rand())),
                     "dst_bytes": int(db * (0.6 + rng.rand())),
                     "src_pkts": max(1, int(sp * (0.6 + rng.rand()))),
                     "dst_pkts": max(1, int(dp * (0.6 + rng.rand()))),
                     "duration": du * (0.6 + rng.rand()), "proto": "tcp"})
    raw = pd.DataFrame(rows)
    X = build_unified_features_ton(raw)[ALL_UNIFIED_FEATURES]
    pipe = Pipeline([("preprocessor", build_unified_preprocessor()),
                     ("model", DecisionTreeClassifier(max_depth=6, random_state=0))])
    pipe.fit(X, y)
    return pipe


def test_multiclass_sklearn_detector_activates_per_class_severity(tmp_path):
    import joblib
    from sentineledge.detection import DetectionRegistry
    from sentineledge.feature_engine import build_unified_features_ton, ALL_UNIFIED_FEATURES

    path = tmp_path / "mc.joblib"
    joblib.dump(_tiny_multiclass_pipeline(), path)
    reg = DetectionRegistry.load_multiclass("tree", path)
    assert reg.is_multiclass
    assert set(reg.class_names) == {"normal", "scanning", "dos", "ddos"}

    raw = pd.DataFrame({
        "src_bytes": [14000, 600, 3000], "dst_bytes": [400, 200, 3000],
        "src_pkts": [300, 8, 40], "dst_pkts": [5, 3, 40],
        "duration": [0.5, 0.4, 8.0], "proto": ["tcp", "tcp", "udp"]})
    X = build_unified_features_ton(raw)[ALL_UNIFIED_FEATURES]
    proba = reg.predict_proba_mc(X)
    assert proba.shape == (3, 4)
    patt = reg.p_attack(X)
    assert np.all((patt >= 0) & (patt <= 1))
    # threat score must respect per-class severity ordering: ddos > scanning
    t_ddos = threat_score(1.0, "ddos")
    t_scan = threat_score(1.0, "scanning")
    assert t_ddos > t_scan and t_scan > 0


def test_gateway_multiclass_emits_named_classes(tmp_path):
    pytest.importorskip("scapy")
    import sys, importlib.util, joblib
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "make_sample_capture", root / "scripts" / "make_sample_capture.py")
    msc = importlib.util.module_from_spec(spec); sys.modules["make_sample_capture"] = msc
    spec.loader.exec_module(msc)
    pcap = tmp_path / "s.pcap"
    msc.build_pcap(str(pcap))

    path = tmp_path / "mc.joblib"
    joblib.dump(_tiny_multiclass_pipeline(), path)
    from gateway.service import Gateway, GatewayConfig
    gw = Gateway(GatewayConfig(detector_kind="tree", detector_path=str(path),
                               multiclass=True, threshold=0.5))
    gw.run_pcap(str(pcap))
    # every emitted event carries a real class name (never the binary "attack"),
    # never "normal", and a threat score consistent with that class
    for e in gw.events:
        assert e.attack_class in {"scanning", "dos", "ddos"}
        assert e.threat == threat_score(e.p_attack, e.attack_class)
