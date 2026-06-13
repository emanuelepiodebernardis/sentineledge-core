"""
SentinelEdge — Gateway Service
=============================

The orchestrator that turns the library pieces into a running system. In the
recommended Phase-1 topology the gateway (a Raspberry Pi or any Linux host with
port-mirrored traffic) does the heavy lifting, and the microcontroller is the
ultra-cheap *classifier* the project is really about — see docs/architecture.md
for why this split, rather than "MCU as sensor", is the honest V1.

Pipeline per processed flow:

    packets --> FlowBuilder --> raw record --> unified 10 features
            --> DetectionRegistry.decision/predict_proba
            --> (if attack) DetectionEvent.sign --> MQTT (TLS)
            --> DriftDetector.observe   (always, for monitoring)

Run it over a PCAP for a reproducible demo, or over a live interface for the
real thing. The attack_lab scripts generate the traffic that lights it up.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from typing import Iterable, List, Optional

import pandas as pd

from sentineledge.flow_builder import FlowBuilder, FlowBuilderConfig, PacketMeta
from sentineledge.flow_builder.builder import iter_pcap, iter_live
from sentineledge.detection import DetectionRegistry
from sentineledge.events import DetectionEvent, EventPublisher, MqttConfig, threat_score
from sentineledge.mlops import DriftDetector


@dataclass
class GatewayConfig:
    node_id: str = "gateway-01"
    detector_kind: str = "kan"          # kan | lightgbm | rf | xgboost | ...
    detector_path: str = ""
    threshold: float = 0.5
    multiclass: bool = False            # name the attack class, not just attack/normal
    publish: bool = False               # off by default; demo runs print
    drift_reference_csv: Optional[str] = None
    drift_window: int = 5000


class Gateway:
    def __init__(self, cfg: GatewayConfig, mqtt: Optional[MqttConfig] = None,
                 hmac_key: Optional[bytes] = None):
        self.cfg = cfg
        self.builder = FlowBuilder(FlowBuilderConfig())
        if cfg.multiclass:
            self.registry = DetectionRegistry.load_multiclass(cfg.detector_kind, cfg.detector_path)
        else:
            self.registry = DetectionRegistry.load(cfg.detector_kind, cfg.detector_path)
        self.publisher: Optional[EventPublisher] = None
        if cfg.publish:
            if mqtt is None or hmac_key is None:
                raise ValueError("publish=True requires mqtt config and hmac_key")
            self.publisher = EventPublisher(mqtt, hmac_key).connect()
        self.drift: Optional[DriftDetector] = None
        if cfg.drift_reference_csv:
            ref = pd.read_csv(cfg.drift_reference_csv)
            self.drift = DriftDetector(ref, window_size=cfg.drift_window)
        self.events: List[DetectionEvent] = []

    # -- core ------------------------------------------------------------- #
    def _handle_raw_batch(self, records: List[dict]) -> None:
        if not records:
            return
        from sentineledge.flow_builder import raw_records_to_unified
        feats = raw_records_to_unified(records)
        if feats.empty:
            return
        if self.drift is not None:
            self.drift.observe(feats)

        if self.cfg.multiclass:
            classes = self.registry.predict_class(feats)
            p_att = self.registry.p_attack(feats)
            for rec, cls_name, p in zip(records, classes, p_att):
                # skip benign and anything under threshold
                if str(cls_name).lower() == "normal" or p < self.cfg.threshold:
                    continue
                ev = self._make_event(rec, float(p), str(cls_name))
                self._emit(ev)
            return

        proba = self.registry.predict_proba(feats)
        decisions = (proba >= self.cfg.threshold).astype(int)
        for rec, p, d in zip(records, proba, decisions):
            if d != 1:
                continue
            ev = self._make_event(rec, float(p), "attack")
            self._emit(ev)

    def _make_event(self, rec: dict, p: float, attack_class: str) -> DetectionEvent:
        # real 5-tuple when available (records now carry endpoints)
        if "orig_ip" in rec:
            fk = (f"{rec['proto']} {rec['orig_ip']}:{rec['orig_port']}"
                  f"->{rec['resp_ip']}:{rec['resp_port']}")
        else:
            fk = f"{rec['proto']}:{rec['src_pkts']}p/{rec['dst_pkts']}p"
        ev = DetectionEvent(
            node_id=self.cfg.node_id,
            flow_key=fk,
            proto=str(rec["proto"]),
            p_attack=p,
            attack_class=attack_class,
            detector=self.registry.label,
        )
        ev.threat = threat_score(p, ev.attack_class)
        return ev

    def _emit(self, ev: DetectionEvent) -> None:
        self.events.append(ev)
        if self.publisher is not None:
            self.publisher.publish(ev)
        else:
            cls = f" class={ev.attack_class}" if self.cfg.multiclass else ""
            print(f"[ATTACK] p={ev.p_attack:.3f} threat={ev.threat:3d}{cls} "
                  f"proto={ev.proto} detector={ev.detector}")

    # -- sources ---------------------------------------------------------- #
    def run_pcap(self, path: str) -> None:
        for pkt in iter_pcap(path, self.builder.cfg.byte_accounting):
            self._handle_raw_batch(self.builder.add(pkt))
        self._handle_raw_batch(self.builder.flush())
        self._finish()

    def run_live(self, iface: str, bpf: str = "ip") -> None:
        try:
            for pkt in iter_live(iface, self.builder.cfg.byte_accounting, bpf):
                self._handle_raw_batch(self.builder.add(pkt))
        except KeyboardInterrupt:
            pass
        finally:
            self._handle_raw_batch(self.builder.flush())
            self._finish()

    def run_packets(self, packets: Iterable[PacketMeta]) -> None:
        """Drive the gateway from an in-memory packet iterable (tests/demos)."""
        for pkt in packets:
            self._handle_raw_batch(self.builder.add(pkt))
        self._handle_raw_batch(self.builder.flush())
        self._finish()

    def _finish(self) -> None:
        s = self.builder.stats
        print(f"\nprocessed {s['packets']} packets, "
              f"{s['flows_emitted']} flows, {len(self.events)} attack events "
              f"(detector={self.registry.label})")
        if self.cfg.multiclass and self.events:
            from collections import Counter
            by_class = Counter(e.attack_class for e in self.events)
            top = ", ".join(f"{c}:{n}" for c, n in by_class.most_common())
            print(f"by class: {top}")
        if self.drift is not None:
            rep = self.drift.report()
            flagged = rep.flagged()
            print(f"drift: {len(flagged)} feature(s) flagged"
                  + (f": {', '.join(flagged)}" if flagged else ""))
        if self.publisher is not None:
            self.publisher.close()


# --------------------------------------------------------------------------- #
# CLI                                                                          #
# --------------------------------------------------------------------------- #

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="SentinelEdge gateway")
    ap.add_argument("--detector", default="kan",
                    help="kan | lightgbm | rf | xgboost | logreg | tree")
    ap.add_argument("--model", required=True, help="path to .joblib or KAN .npz")
    ap.add_argument("--pcap", help="run over a PCAP file")
    ap.add_argument("--iface", help="run over a live interface (needs root)")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--multiclass", action="store_true",
                    help="name the attack class (model trained on the `type` column)")
    ap.add_argument("--node-id", default="gateway-01")
    ap.add_argument("--drift-ref", help="CSV of training unified features for drift")
    ap.add_argument("--publish", action="store_true",
                    help="publish signed events over MQTT/TLS")
    args = ap.parse_args(argv)

    cfg = GatewayConfig(
        node_id=args.node_id, detector_kind=args.detector, detector_path=args.model,
        threshold=args.threshold, multiclass=args.multiclass,
        publish=args.publish, drift_reference_csv=args.drift_ref,
    )
    mqtt = None
    key = None
    if args.publish:
        mqtt = MqttConfig(
            host=os.environ.get("SE_MQTT_HOST", "localhost"),
            port=int(os.environ.get("SE_MQTT_PORT", "8883")),
            username=os.environ.get("SE_MQTT_USER"),
            password=os.environ.get("SE_MQTT_PASS"),
            ca_cert=os.environ.get("SE_MQTT_CA"),
        )
        key = os.environ.get("SE_HMAC_KEY", "").encode()
        if not key:
            print("error: set SE_HMAC_KEY to sign events", file=sys.stderr)
            return 2

    gw = Gateway(cfg, mqtt=mqtt, hmac_key=key)
    if args.pcap:
        gw.run_pcap(args.pcap)
    elif args.iface:
        gw.run_live(args.iface)
    else:
        print("error: provide --pcap or --iface", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
