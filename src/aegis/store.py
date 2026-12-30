"""Thread-safe SQLite store for incidents, cooldown windows, and immutable audit entries."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aegis.audit import GENESIS_HASH, build_audit_entry, verify_audit_chain
from aegis.models import AuditEntry, IncidentRecord


class StateStore:
    """Durable local state backing the control plane (swap-ready for PostgreSQL)."""

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self._lock = threading.Lock()
        self._db_str = str(db_path)
        if self._db_str != ":memory:":
            Path(self._db_str).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_str, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    service TEXT NOT NULL,
                    status TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    data_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_fp ON incidents(fingerprint);

                CREATE TABLE IF NOT EXISTS action_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    service TEXT NOT NULL,
                    action TEXT NOT NULL,
                    executed_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_action_svc_ts ON action_history(service, executed_at);

                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def save_incident(self, incident: IncidentRecord) -> None:
        payload = incident.model_dump_json()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO incidents (incident_id, fingerprint, service, status, updated_at, data_json)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at,
                    data_json = excluded.data_json
                """,
                (
                    incident.incident_id,
                    incident.fingerprint,
                    incident.service,
                    incident.status.value,
                    incident.updated_at.isoformat(),
                    payload,
                ),
            )
            self._conn.commit()

    def get_incident(self, incident_id: str) -> IncidentRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT data_json FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        if row is None:
            return None
        return IncidentRecord.model_validate_json(row["data_json"])

    def find_recent_by_fingerprint(
        self, fingerprint: str, window_seconds: int
    ) -> IncidentRecord | None:
        cutoff = (datetime.now(UTC) - timedelta(seconds=window_seconds)).isoformat()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT data_json FROM incidents
                WHERE fingerprint = ? AND updated_at >= ? AND status != 'resolved'
                ORDER BY updated_at DESC LIMIT 1
                """,
                (fingerprint, cutoff),
            ).fetchone()
        if row is None:
            return None
        return IncidentRecord.model_validate_json(row["data_json"])

    def list_incidents(self, limit: int = 50) -> list[IncidentRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT data_json FROM incidents ORDER BY updated_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [IncidentRecord.model_validate_json(r["data_json"]) for r in rows]

    def record_action_execution(self, service: str, action: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO action_history (service, action, executed_at) VALUES (?, ?, ?)",
                (service, action, datetime.now(UTC).isoformat()),
            )
            self._conn.commit()

    def count_recent_actions(self, service: str, window_minutes: int = 60) -> int:
        cutoff = (datetime.now(UTC) - timedelta(minutes=window_minutes)).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM action_history WHERE service = ? AND executed_at >= ?",
                (service, cutoff),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def append_audit(
        self, event_type: str, incident_id: str, actor: str, payload: dict[str, Any]
    ) -> AuditEntry:
        with self._lock:
            last = self._conn.execute(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            next_seq = (int(last["seq"]) + 1) if last else 1
            prev_hash = str(last["entry_hash"]) if last else GENESIS_HASH
            entry = build_audit_entry(
                seq=next_seq,
                event_type=event_type,
                incident_id=incident_id,
                actor=actor,
                payload=payload,
                prev_hash=prev_hash,
            )
            self._conn.execute(
                """
                INSERT INTO audit_log
                (seq, timestamp, event_type, incident_id, actor, payload_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.seq,
                    entry.timestamp.isoformat(),
                    entry.event_type,
                    entry.incident_id,
                    entry.actor,
                    json.dumps(entry.payload, sort_keys=True, default=str),
                    entry.prev_hash,
                    entry.entry_hash,
                ),
            )
            self._conn.commit()
            return entry

    def list_audit(self, limit: int = 200) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY seq ASC LIMIT ?", (limit,)
            ).fetchall()
        return [
            AuditEntry(
                seq=int(r["seq"]),
                timestamp=datetime.fromisoformat(r["timestamp"]),
                event_type=str(r["event_type"]),
                incident_id=str(r["incident_id"]),
                actor=str(r["actor"]),
                payload=json.loads(r["payload_json"]),
                prev_hash=str(r["prev_hash"]),
                entry_hash=str(r["entry_hash"]),
            )
            for r in rows
        ]

    def verify_audit(self) -> tuple[bool, int | None, str]:
        return verify_audit_chain(self.list_audit(limit=100000))

    def close(self) -> None:
        with self._lock:
            self._conn.close()
