"""Signal normalization and fingerprint-based alert storm deduplication."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from aegis.models import AlertSignal, Severity, SignalSource


def compute_fingerprint(signal: AlertSignal) -> str:
    """Stable incident correlation key grouping duplicate or flapping symptoms."""
    key_parts = [
        signal.namespace.lower(),
        signal.service.lower(),
        signal.labels.get("incident_group", "").lower()
        or signal.metric_name.lower()
        or signal.title.lower(),
    ]
    raw = "|".join(key_parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def normalize_alertmanager_payload(payload: dict[str, Any]) -> list[AlertSignal]:
    """Convert Prometheus Alertmanager webhook JSON into normalized AlertSignals."""
    alerts = payload.get("alerts", [])
    results: list[AlertSignal] = []
    for raw in alerts:
        labels = {str(k): str(v) for k, v in (raw.get("labels") or {}).items()}
        annotations = {str(k): str(v) for k, v in (raw.get("annotations") or {}).items()}
        sev_raw = labels.get("severity", "medium").lower()
        severity = _parse_severity(sev_raw)
        service = (
            labels.get("service") or labels.get("app") or labels.get("job") or "unknown-service"
        )
        namespace = labels.get("namespace", "default")
        alertname = labels.get("alertname", "AlertmanagerAlert")
        starts_at = _parse_timestamp(raw.get("startsAt"))

        error_rate = _try_float(annotations.get("error_rate") or labels.get("error_rate"))
        latency_p99 = _try_float(annotations.get("latency_p99_ms") or labels.get("latency_p99_ms"))
        logs_raw = annotations.get("logs", "")
        logs = [line.strip() for line in logs_raw.splitlines() if line.strip()]

        results.append(
            AlertSignal(
                signal_id=f"am-{uuid.uuid4().hex[:8]}",
                source=SignalSource.ALERTMANAGER,
                service=service,
                namespace=namespace,
                severity=severity,
                title=annotations.get("summary") or alertname,
                summary=annotations.get("description") or annotations.get("summary") or alertname,
                metric_name=labels.get("metric", alertname),
                error_rate=error_rate,
                latency_p99_ms=latency_p99,
                labels=labels,
                logs=logs,
                timestamp=starts_at,
            )
        )
    return results


def _parse_severity(raw: str) -> Severity:
    mapping = {
        "critical": Severity.CRITICAL,
        "page": Severity.CRITICAL,
        "high": Severity.HIGH,
        "error": Severity.HIGH,
        "warning": Severity.MEDIUM,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
    }
    return mapping.get(raw, Severity.MEDIUM)


def _parse_timestamp(raw: Any) -> datetime:
    if isinstance(raw, str) and raw:
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def _try_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
