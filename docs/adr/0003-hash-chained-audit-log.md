# ADR-0003: Append-Only SHA-256 Hash-Chained Audit Ledger

- **Status**: Accepted
- **Date**: 2026-12-29

## Context
When autonomous or AI-assisted systems influence production incidents, post-incident forensics and compliance auditors require proof that reasoning inputs, policy verdicts, and human approvals were not altered retroactively.

## Decision
Every state transition (`incident_triaged`, `signal_deduplicated`, `remediation_approved`, `remediation_rejected`) is appended to a sequential ledger where:

`entry_hash = SHA256(canonical_json({seq, timestamp, event_type, incident_id, actor, payload, prev_hash}))`

Genesis entry `seq=1` uses 64 zeros as `prev_hash`. In production AWS deployments (`deploy/terraform/`), exported snapshots target a KMS-encrypted S3 Object Lock (WORM) bucket.

## Consequences
- Any retroactive deletion, reorder, or payload mutation breaks verification immediately via `aegis verify-audit` or `GET /api/v1/audit`.
