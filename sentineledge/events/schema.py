"""
SentinelEdge — Event Bus
=======================

Detections only matter if they reach a place that can act on them, and a
security platform whose alarms anyone can forge is worse than no platform. This
module defines the event contract and ships it over MQTT with two
non-negotiables for a security product:

* **TLS** between every edge node and the broker.
* **Per-event HMAC signatures**, so the gateway can reject events that were not
  produced by a node holding the shared key. Without this, ``mosquitto_pub``
  from any host on the network can inject "all clear" or fake-attack events.

The threat score is defined explicitly (the source documents left it as a
TODO):

    threat_score = round(100 * p_attack * severity * novelty)

where ``p_attack`` is the model probability, ``severity`` is a per-class weight
(scan < dos < ddos < ransomware, etc.), and ``novelty`` rewards the first sight
of a (src, class) pair within a time window so a repeated alert storm does not
dominate triage. The gateway computes severity/novelty; the edge supplies
``p_attack``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass, asdict, field
from typing import Dict, Optional


# --------------------------------------------------------------------------- #
# Severity weights (tunable; documented in docs/threat_model.md)              #
# --------------------------------------------------------------------------- #

SEVERITY: Dict[str, float] = {
    "normal": 0.0,
    "scanning": 0.4,
    "scan": 0.4,
    "injection": 0.6,
    "xss": 0.6,
    "password": 0.6,
    "mitm": 0.7,
    "dos": 0.8,
    "ddos": 0.9,
    "backdoor": 0.95,
    "ransomware": 1.0,
    "attack": 0.8,   # binary-mode generic attack
}


def severity_of(attack_class: str) -> float:
    return SEVERITY.get(attack_class.lower(), 0.8)


def threat_score(p_attack: float, attack_class: str, novelty: float = 1.0) -> int:
    p = max(0.0, min(1.0, float(p_attack)))
    sev = severity_of(attack_class)
    nov = max(0.0, min(1.0, float(novelty)))
    return int(round(100.0 * p * sev * nov))


# --------------------------------------------------------------------------- #
# Event schema                                                                #
# --------------------------------------------------------------------------- #

SCHEMA_VERSION = "1.0"


@dataclass
class DetectionEvent:
    """A single flow classification, ready to publish."""

    node_id: str                      # which edge/gateway produced this
    flow_key: str                     # canonical 5-tuple as a string
    proto: str
    p_attack: float                   # model probability of "attack"
    attack_class: str = "attack"      # multiclass label, or "attack"/"normal"
    detector: str = "unknown"         # which model decided (lightgbm/kan/...)
    threat: int = 0                   # threat score 0-100 (set by gateway)
    ts: float = field(default_factory=time.time)
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    schema: str = SCHEMA_VERSION
    sig: Optional[str] = None         # HMAC-SHA256 over the canonical payload

    # -- signing ---------------------------------------------------------- #
    def _signable(self) -> bytes:
        """Canonical bytes the signature covers (everything except sig)."""
        payload = {k: v for k, v in asdict(self).items() if k != "sig"}
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

    def sign(self, key: bytes) -> "DetectionEvent":
        self.sig = hmac.new(key, self._signable(), hashlib.sha256).hexdigest()
        return self

    def verify(self, key: bytes) -> bool:
        if not self.sig:
            return False
        expected = hmac.new(key, self._signable(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, self.sig)

    # -- (de)serialisation ----------------------------------------------- #
    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"))

    @classmethod
    def from_json(cls, raw: str | bytes) -> "DetectionEvent":
        d = json.loads(raw)
        return cls(**d)


# --------------------------------------------------------------------------- #
# MQTT publisher (TLS + signed payloads)                                       #
# --------------------------------------------------------------------------- #

@dataclass
class MqttConfig:
    host: str = "localhost"
    port: int = 8883                  # TLS port by default, not 1883
    topic: str = "sentineledge/events"
    username: Optional[str] = None
    password: Optional[str] = None
    ca_cert: Optional[str] = None     # path to CA bundle; required for real TLS
    client_cert: Optional[str] = None
    client_key: Optional[str] = None
    tls: bool = True
    qos: int = 1


class EventPublisher:
    """Publishes signed :class:`DetectionEvent`s to an MQTT broker over TLS.

    paho-mqtt is imported lazily so importing the package (and running the unit
    tests) needs no broker. Call :meth:`connect` before :meth:`publish`.
    """

    def __init__(self, config: MqttConfig, hmac_key: bytes):
        self.cfg = config
        self._key = hmac_key
        self._client = None

    def connect(self):
        import paho.mqtt.client as mqtt
        c = mqtt.Client()
        if self.cfg.username:
            c.username_pw_set(self.cfg.username, self.cfg.password)
        if self.cfg.tls:
            # Refuse to run "secure" transport without a CA to verify against.
            if not self.cfg.ca_cert:
                raise ValueError(
                    "TLS enabled but no ca_cert provided; refusing to publish "
                    "security events over an unverified channel.")
            c.tls_set(ca_certs=self.cfg.ca_cert,
                      certfile=self.cfg.client_cert,
                      keyfile=self.cfg.client_key)
        c.connect(self.cfg.host, self.cfg.port, keepalive=30)
        c.loop_start()
        self._client = c
        return self

    def publish(self, event: DetectionEvent) -> None:
        if self._client is None:
            raise RuntimeError("call connect() before publish()")
        event.sign(self._key)
        self._client.publish(self.cfg.topic, event.to_json(), qos=self.cfg.qos)

    def close(self) -> None:
        if self._client is not None:
            self._client.loop_stop()
            self._client.disconnect()
            self._client = None
