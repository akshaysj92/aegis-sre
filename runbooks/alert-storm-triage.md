# Alert Storm Triage Runbook

## Symptoms
- Sudden burst of duplicate or derivative symptom alerts from a single flapping service or consumer group.
- Risk of paging fatigue obscuring the underlying root-cause incident.

## Mitigation
1. Group incoming signals by stable correlation fingerprint (`namespace|service|incident_group`).
2. Keep the single parent incident open while counting deduplicated symptoms for SLA visibility.
3. Apply `suppress_alert_storm` window (default 300s) before escalating downstream noise.

## Verification
- On-call paging volume drops sharply while total ingested telemetry remains fully audited.
