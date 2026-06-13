# Security model

A security platform whose own control plane is insecure is an own-goal. V1
addresses the basics up front.

## Threats considered
| Threat                                   | Mitigation in V1                          |
|------------------------------------------|-------------------------------------------|
| Forged events ("all clear" / fake alarm) | Per-event **HMAC-SHA256** signature; gateway rejects unverifiable events |
| Eavesdropping on the event bus           | **TLS** required; broker refuses anonymous + plaintext (1883 not exposed) |
| Rogue node joining the bus               | Broker username/password over TLS; optional **mTLS** (`require_certificate true`) |
| Replay of a captured event               | `event_id` + `ts` in the signed payload enable dedup/freshness windows (gateway-side) |
| Unbounded memory on the edge/gateway     | FlowBuilder `max_table_size` backpressure + GC |

## Explicitly out of scope for V1 (tracked in roadmap)
- Key rotation / per-node key provisioning (V2)
- Broker high-availability and authZ policies per topic (V2)
- Adversarial-ML robustness of the detector itself (research track)

## Operational notes
- Never commit `deploy/mosquitto/certs/`, `passwd`, or real `SE_HMAC_KEY`
  (`.gitignore` covers them).
- The HMAC key is a shared secret in V1; treat it like one. mTLS + per-node keys
  is the V2 hardening path.
