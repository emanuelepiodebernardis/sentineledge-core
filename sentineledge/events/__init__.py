"""Event bus: signed detection events over TLS MQTT, with explicit threat scoring."""
from .schema import (  # noqa: F401
    DetectionEvent, EventPublisher, MqttConfig,
    threat_score, severity_of, SEVERITY, SCHEMA_VERSION,
)
__all__ = ["DetectionEvent", "EventPublisher", "MqttConfig",
           "threat_score", "severity_of", "SEVERITY", "SCHEMA_VERSION"]
