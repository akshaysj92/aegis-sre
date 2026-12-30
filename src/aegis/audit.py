"""Append-only SHA-256 hash-chained tamper-evident audit ledger."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from aegis.models import AuditEntry

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    seq: int,
    timestamp_iso: str,
    event_type: str,
    incident_id: str,
    actor: str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "seq": seq,
            "timestamp": timestamp_iso,
            "event_type": event_type,
            "incident_id": incident_id,
            "actor": actor,
            "payload": payload,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_audit_entry(
    seq: int,
    event_type: str,
    incident_id: str,
    actor: str,
    payload: dict[str, Any],
    prev_hash: str,
    timestamp: datetime | None = None,
) -> AuditEntry:
    ts = (timestamp or datetime.now(UTC)).replace(microsecond=0)
    digest = compute_entry_hash(
        seq=seq,
        timestamp_iso=ts.isoformat(),
        event_type=event_type,
        incident_id=incident_id,
        actor=actor,
        payload=payload,
        prev_hash=prev_hash,
    )
    return AuditEntry(
        seq=seq,
        timestamp=ts,
        event_type=event_type,
        incident_id=incident_id,
        actor=actor,
        payload=payload,
        prev_hash=prev_hash,
        entry_hash=digest,
    )


def verify_audit_chain(entries: list[AuditEntry]) -> tuple[bool, int | None, str]:
    """Verify integrity of the full SHA-256 chain. Returns (valid, broken_seq, message)."""
    expected_prev = GENESIS_HASH
    for expected_seq, entry in enumerate(entries, start=1):
        if entry.seq != expected_seq:
            return False, entry.seq, f"Sequence gap: expected {expected_seq}, found {entry.seq}."
        if entry.prev_hash != expected_prev:
            return False, entry.seq, f"Previous hash mismatch at seq={entry.seq}."
        recomputed = compute_entry_hash(
            seq=entry.seq,
            timestamp_iso=entry.timestamp.isoformat(),
            event_type=entry.event_type,
            incident_id=entry.incident_id,
            actor=entry.actor,
            payload=entry.payload,
            prev_hash=entry.prev_hash,
        )
        if entry.entry_hash != recomputed:
            return False, entry.seq, f"Entry payload tampered at seq={entry.seq}."
        expected_prev = entry.entry_hash
    return True, None, f"Verified {len(entries)} immutable audit entries."
