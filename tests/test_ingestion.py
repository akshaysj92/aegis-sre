from aegis.ingestion import compute_fingerprint, normalize_alertmanager_payload
from aegis.models import AlertSignal, Severity


def test_fingerprint_groups_duplicate_alert_storm() -> None:
    s1 = AlertSignal(
        signal_id="1",
        service="notification-worker",
        namespace="messaging",
        title="Lag #1",
        summary="storm",
        labels={"incident_group": "notif-storm"},
    )
    s2 = AlertSignal(
        signal_id="2",
        service="notification-worker",
        namespace="messaging",
        title="Lag #2",
        summary="storm",
        labels={"incident_group": "notif-storm"},
    )
    assert compute_fingerprint(s1) == compute_fingerprint(s2)


def test_normalize_alertmanager_webhook() -> None:
    payload = {
        "alerts": [
            {
                "labels": {
                    "alertname": "High5xxRate",
                    "service": "order-service",
                    "namespace": "commerce",
                    "severity": "critical",
                },
                "annotations": {
                    "summary": "5xx spike after deploy",
                    "error_rate": "0.09",
                    "latency_p99_ms": "1250",
                    "logs": "ERROR timeout\nWARN retrying",
                },
                "startsAt": "2026-12-29T12:00:00Z",
            }
        ]
    }
    signals = normalize_alertmanager_payload(payload)
    assert len(signals) == 1
    assert signals[0].severity == Severity.CRITICAL
    assert signals[0].service == "order-service"
    assert signals[0].error_rate == 0.09
    assert len(signals[0].logs) == 2
