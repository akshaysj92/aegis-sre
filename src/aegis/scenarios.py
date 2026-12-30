"""Realistic cloud-native failure scenarios for demos, UI simulation, and CI evals."""

from __future__ import annotations

import uuid
from typing import Any

from aegis.models import AlertSignal, Severity, SignalSource


def build_scenarios() -> dict[str, dict[str, Any]]:
    """Return catalog of production-like incident scenarios."""
    return {
        "bad_canary_rollout": {
            "label": "Bad Canary Rollout (order-service)",
            "description": "Argo Rollout v2.5.0-canary triggers 5xx spike across checkout.",
            "signals": [
                AlertSignal(
                    signal_id=f"sim-{uuid.uuid4().hex[:8]}",
                    source=SignalSource.ARGOCD,
                    service="order-service",
                    namespace="commerce",
                    severity=Severity.HIGH,
                    title="5xx spike after canary rollout v2.5.0-canary",
                    summary="HTTP 502/504 error rate jumped from 0.12% to 8.4% 90s after rollout revision v2.5.0-canary.",
                    metric_name="http_requests_5xx_rate",
                    error_rate=0.084,
                    latency_p99_ms=1420.0,
                    labels={
                        "app": "order-service",
                        "incident_group": "order-canary-5xx",
                        "env": "prod",
                    },
                    logs=[
                        "ERROR checkout.handler: nil pointer dereference in tax_calculator.v2",
                        "WARN envoy: upstream reset before response headers (canary weight 20%)",
                    ],
                    recent_change={
                        "source": "argocd",
                        "previous_revision": "v2.4.1",
                        "new_revision": "v2.5.0-canary",
                        "author": "release-bot",
                        "commit": "a91c4e2",
                    },
                )
            ],
        },
        "oomkill_memory_leak": {
            "label": "OOMKilled Memory Leak (inventory-service)",
            "description": "Worker pods hitting exit code 137 under monotonic heap growth.",
            "signals": [
                AlertSignal(
                    signal_id=f"sim-{uuid.uuid4().hex[:8]}",
                    source=SignalSource.KUBERNETES,
                    service="inventory-service",
                    namespace="commerce",
                    severity=Severity.HIGH,
                    title="Pod OOMKilled crash loop detected",
                    summary="Container inventory-api terminated with exit code 137 (OOMKilled) 4 times in 12 minutes.",
                    metric_name="kube_pod_container_status_restarts_total",
                    error_rate=0.032,
                    latency_p99_ms=890.0,
                    labels={
                        "app": "inventory-service",
                        "reason": "OOMKilled",
                        "incident_group": "inv-oom",
                    },
                    logs=[
                        "runtime: out of memory allocating 67108864-byte block (cgroup limit 1Gi)",
                        "kubelet: Back-off restarting failed container inventory-api exit code 137",
                    ],
                )
            ],
        },
        "db_connection_pool_exhaustion": {
            "label": "DB Connection Pool Exhaustion (payment-service)",
            "description": "Tier-0 payment service saturating PgBouncer pool, risking revenue path.",
            "signals": [
                AlertSignal(
                    signal_id=f"sim-{uuid.uuid4().hex[:8]}",
                    source=SignalSource.OPENTELEMETRY,
                    service="payment-service",
                    namespace="payments",
                    severity=Severity.CRITICAL,
                    title="PgBouncer connection pool exhausted",
                    summary="SQLSTATE 53300: too many connections on postgres-payments; checkout latency p99 > 4s.",
                    metric_name="pgbouncer_pools_cl_waiting",
                    error_rate=0.145,
                    latency_p99_ms=4300.0,
                    labels={"app": "payment-service", "incident_group": "pay-db-pool"},
                    logs=[
                        "FATAL: remaining connection slots are reserved for superuser (SQLSTATE 53300)",
                        "pgbouncer: client wait time exceeded 3000ms pool_size=80 active=80 waiting=142",
                    ],
                )
            ],
        },
        "coredns_latency_spike": {
            "label": "CoreDNS Latency Spike (kube-system)",
            "description": "Protected namespace DNS degradation demonstrating policy denial guardrails.",
            "signals": [
                AlertSignal(
                    signal_id=f"sim-{uuid.uuid4().hex[:8]}",
                    source=SignalSource.ALERTMANAGER,
                    service="coredns",
                    namespace="kube-system",
                    severity=Severity.CRITICAL,
                    title="CoreDNS lookup timeout and SERVFAIL spike",
                    summary="Cluster DNS p99 exceeded 850ms with intermittent SERVFAIL impacting all namespaces.",
                    metric_name="coredns_dns_request_duration_seconds",
                    error_rate=0.06,
                    latency_p99_ms=870.0,
                    labels={"app": "coredns", "incident_group": "dns-latency"},
                    logs=[
                        "[ERROR] plugin/errors: SERVFAIL cluster.local. i/o timeout",
                        "conntrack: table full dropping UDP 53 packets on node ip-10-0-14-92",
                    ],
                )
            ],
        },
        "tls_certificate_expiry": {
            "label": "TLS Certificate Expiry (edge-gateway)",
            "description": "x509 expiry approaching on tier-0 ingress requiring approval gate.",
            "signals": [
                AlertSignal(
                    signal_id=f"sim-{uuid.uuid4().hex[:8]}",
                    source=SignalSource.ALERTMANAGER,
                    service="edge-gateway",
                    namespace="ingress",
                    severity=Severity.HIGH,
                    title="TLS certificate expiring in < 6 hours",
                    summary="cert-manager failed HTTP-01 renewal for edge-gateway x509 certificate; TLS handshake alerts firing.",
                    metric_name="certmanager_certificate_expiration_timestamp_seconds",
                    error_rate=0.015,
                    latency_p99_ms=210.0,
                    labels={"app": "edge-gateway", "incident_group": "edge-tls-exp"},
                    logs=[
                        "x509: certificate expires in 5h42m; cert-manager challenge solver returned HTTP 403",
                        "ingress-nginx: SSL handshake warning for api.acme.example",
                    ],
                )
            ],
        },
        "alert_storm_noise": {
            "label": "Alert Storm Burst (notification-worker)",
            "description": "8 duplicate symptom alerts collapsed into a single incident fingerprint.",
            "signals": [
                AlertSignal(
                    signal_id=f"sim-storm-{i}",
                    source=SignalSource.ALERTMANAGER,
                    service="notification-worker",
                    namespace="messaging",
                    severity=Severity.MEDIUM,
                    title=f"Alert storm duplicate consumer lag symptom #{i + 1}",
                    summary="Correlated flapping alert storm burst from notification-worker consumer group.",
                    metric_name="kafka_consumer_lag",
                    error_rate=0.01,
                    latency_p99_ms=340.0,
                    labels={"app": "notification-worker", "incident_group": "notif-storm"},
                    logs=[
                        "WARN kafka: alert storm cascading symptom consumer lag threshold breached"
                    ],
                )
                for i in range(8)
            ],
        },
    }
