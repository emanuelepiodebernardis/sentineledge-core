# Threat scoring

The source plans left "Threat Score 0–100" undefined. SentinelEdge defines it:

    threat_score = round( 100 · p_attack · severity(class) · novelty )

- **p_attack** — model probability for the flow (edge or gateway).
- **severity(class)** — per-class weight in `events/schema.py::SEVERITY`,
  e.g. scanning 0.4 < dos 0.8 < ddos 0.9 < ransomware 1.0. A confident scan and
  a confident ransomware hit should not carry the same urgency.
- **novelty** ∈ [0,1] — gateway rewards the first sighting of a (source, class)
  pair within a window so a repeated-alert storm doesn't drown triage. Default
  1.0 until the gateway maintains the window (V2).

Severity weights are policy, not physics: tune them in `SEVERITY` to your
environment and document the rationale here.
