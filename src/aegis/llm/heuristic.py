"""Zero-key deterministic SRE reasoning provider for CI, local demos, and fallback."""

from __future__ import annotations

from typing import Any

from aegis.llm.base import InvestigationDraft
from aegis.models import (
    AlertSignal,
    BlastRadiusReport,
    EvidenceItem,
    ProposedAction,
    TokenUsage,
)


class HeuristicProvider:
    """Rule-guided structured investigator grounded strictly in collected evidence IDs."""

    name = "heuristic"

    def synthesize(
        self,
        signal: AlertSignal,
        blast_radius: BlastRadiusReport,
        evidence: list[EvidenceItem],
        context: dict[str, Any],
    ) -> InvestigationDraft:
        primary_corpus = " ".join(
            [
                signal.title,
                signal.summary,
                signal.metric_name,
                " ".join(signal.logs),
                str(signal.recent_change or ""),
                signal.service,
                signal.namespace,
            ]
        ).lower()

        cited = [ev.evidence_id for ev in evidence[:5]]

        scores = {
            "bad_canary_rollout": _score_terms(
                primary_corpus,
                [
                    ("canary", 4),
                    ("rollout", 4),
                    ("previous_revision", 5),
                    ("new_revision", 5),
                    ("5xx spike", 3),
                    ("argocd", 3),
                ],
            ),
            "oomkill_memory_leak": _score_terms(
                primary_corpus,
                [
                    ("oomkill", 5),
                    ("oomkilled", 5),
                    ("exit code 137", 5),
                    ("out of memory", 4),
                    ("memory leak", 4),
                    ("cgroup limit", 3),
                ],
            ),
            "db_connection_pool_exhaustion": _score_terms(
                primary_corpus,
                [
                    ("pgbouncer", 5),
                    ("sqlstate 53300", 5),
                    ("connection pool", 4),
                    ("too many connections", 4),
                    ("pool exhausted", 4),
                    ("waiting=", 3),
                ],
            ),
            "coredns_latency_spike": _score_terms(
                primary_corpus,
                [
                    ("coredns", 5),
                    ("servfail", 5),
                    ("conntrack", 4),
                    ("lookup timeout", 4),
                    ("dns", 3),
                    ("nxdomain", 3),
                ],
            ),
            "tls_certificate_expiry": _score_terms(
                primary_corpus,
                [
                    ("x509", 5),
                    ("cert-manager", 5),
                    ("certificate", 4),
                    ("tls handshake", 4),
                    ("ssl handshake", 4),
                    ("expiring", 3),
                ],
            ),
            "alert_storm_noise": _score_terms(
                primary_corpus,
                [
                    ("alert storm", 5),
                    ("duplicate", 3),
                    ("flapping", 3),
                    ("cascading symptom", 4),
                    ("consumer lag", 2),
                ],
            ),
        }
        best_category, best_score = max(scores.items(), key=lambda kv: kv[1])
        category = best_category if best_score >= 3 else "unknown_degradation"

        if category == "bad_canary_rollout":
            prev_rev = (signal.recent_change or {}).get("previous_revision", "v2.4.1")
            bad_rev = (signal.recent_change or {}).get("new_revision", "v2.5.0-canary")
            summary = (
                f"Error spike on '{signal.service}' strongly correlates with rollout {bad_rev} "
                f"(blast radius {blast_radius.blast_radius_score}/100 across "
                f"{blast_radius.impacted_services_count} services). Recommend freezing canary "
                f"traffic immediately and preparing rollback to {prev_rev}."
            )
            confidence = 0.91
            alternatives = [
                "Downstream database latency regression coinciding with deployment window",
                "Upstream traffic burst exposing pre-existing serialization bottleneck",
            ]
            actions = [
                ProposedAction(
                    action="freeze_canary",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"reason": f"halt {bad_rev} rollout"},
                    rationale="Stop further progressive delivery exposure while root cause is verified.",
                    expected_effect="Caps error impact at current canary weight.",
                ),
                ProposedAction(
                    action="rollback_deployment",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"target_revision": prev_rev, "from_revision": bad_rev},
                    rationale=f"Revert '{signal.service}' to last known good revision {prev_rev}.",
                    expected_effect="Restores error rate and latency to pre-deploy baseline.",
                ),
            ]
        elif category == "oomkill_memory_leak":
            summary = (
                f"Pods in '{signal.service}' are terminating with OOMKilled (exit 137), "
                f"indicating memory saturation or an unbounded allocation leak. "
                f"Blast radius is {blast_radius.blast_radius_score}/100."
            )
            confidence = 0.89
            alternatives = [
                "Sudden batch payload size increase exceeding current container memory limit",
                "JVM/runtime GC tuning drift after base image update",
            ]
            actions = [
                ProposedAction(
                    action="scale_replicas",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"replica_delta": 2},
                    rationale="Spread in-flight heap pressure across additional pods to curb OOM churn.",
                    expected_effect="Reduces per-pod memory utilization while leak is diagnosed.",
                ),
                ProposedAction(
                    action="restart_pod",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"strategy": "rolling-single-pod"},
                    rationale="Replace degraded pod exhibiting monotonic heap growth.",
                    expected_effect="Temporarily reclaims leaked memory without dropping capacity.",
                ),
            ]
        elif category == "db_connection_pool_exhaustion":
            summary = (
                f"'{signal.service}' is exhausting database connections (pool saturation / queueing). "
                f"Upstream callers ({', '.join(blast_radius.upstream_impacted[:3]) or 'none'}) "
                f"experience cascading timeouts."
            )
            confidence = 0.88
            alternatives = [
                "Long-running unindexed query holding transactions open",
                "Auto-scaling burst created more app pods than PgBouncer max_client_conn",
            ]
            actions = [
                ProposedAction(
                    action="flush_connection_pool",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"mode": "graceful-drain"},
                    rationale="Recycle stalled idle-in-transaction connections blocking healthy requests.",
                    expected_effect="Restores free pool slots and lowers p99 wait time.",
                ),
                ProposedAction(
                    action="page_oncall",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"team": blast_radius.owner, "severity": signal.severity.value},
                    rationale="Database contention requires owner verification before scaling writers.",
                    expected_effect="Alerts data-platform & service owner with full evidence bundle.",
                ),
            ]
        elif category == "coredns_latency_spike":
            summary = (
                f"Cluster DNS resolution latency is elevated on '{signal.service}' inside protected "
                f"namespace '{signal.namespace}'. Mutating actions are restricted by policy; "
                f"immediate SRE escalation is recommended."
            )
            confidence = 0.87
            alternatives = [
                "Conntrack table exhaustion on worker nodes dropping UDP 53 packets",
                "Upstream VPC DNS resolver throttling burst queries from ndots:5 retries",
            ]
            actions = [
                ProposedAction(
                    action="restart_pod",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"scope": "single-canary-replica"},
                    rationale="Attempt safe pod recycle if permitted by namespace policy.",
                    expected_effect="Clears stale socket state on degraded resolver pod.",
                ),
                ProposedAction(
                    action="page_oncall",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"team": blast_radius.owner, "severity": "critical"},
                    rationale="kube-system DNS issues carry cluster-wide blast radius.",
                    expected_effect="Pages platform-infra with upstream dependency graph.",
                ),
            ]
        elif category == "tls_certificate_expiry":
            summary = (
                f"TLS handshake failures and x509 expiry signals detected on '{signal.service}'. "
                f"Customer-facing traffic is at immediate risk."
            )
            confidence = 0.93
            alternatives = [
                "ACME HTTP-01 challenge blocked by ingress WAF or NetworkPolicy",
                "Secret mounted stale cert after controller restart",
            ]
            actions = [
                ProposedAction(
                    action="renew_certificate",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"issuer": "letsencrypt-prod"},
                    rationale="Trigger cert-manager renewal and verify reloaded TLS secret.",
                    expected_effect="Restores valid TLS chain across edge listeners.",
                ),
                ProposedAction(
                    action="page_oncall",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"team": blast_radius.owner, "severity": signal.severity.value},
                    rationale="Requires verification of ACME challenge and CDN edge propagation.",
                    expected_effect="Engages platform-edge owner with expiry details.",
                ),
            ]
        elif category == "alert_storm_noise":
            summary = (
                f"High volume of correlated symptom alerts detected for '{signal.service}'. "
                f"Fingerprint grouping collapses noise so responders focus on the single root incident."
            )
            confidence = 0.86
            alternatives = [
                "Intermittent scrape target timeout triggering parallel alert rules",
            ]
            actions = [
                ProposedAction(
                    action="suppress_alert_storm",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"window_seconds": 300},
                    rationale="Suppress duplicate derivative alerts under parent incident fingerprint.",
                    expected_effect="Reduces paging fatigue while keeping full signal timeline.",
                ),
            ]
        else:
            category = "unknown_degradation"
            summary = (
                f"Anomalous signal observed on '{signal.service}' ({signal.title}). "
                f"Insufficient deterministic signature for autonomous mutation; escalating to on-call."
            )
            confidence = 0.52
            alternatives = [
                "Transient upstream dependency jitter",
                "Unmodeled resource saturation (CPU throttling or disk I/O)",
            ]
            actions = [
                ProposedAction(
                    action="page_oncall",
                    target_service=signal.service,
                    namespace=signal.namespace,
                    parameters={"team": blast_radius.owner, "severity": signal.severity.value},
                    rationale="Low-confidence findings must be triaged by a human SRE.",
                    expected_effect="Delivers complete evidence timeline to service owner.",
                ),
            ]

        return InvestigationDraft(
            root_cause_category=category,
            summary=summary,
            confidence=confidence,
            cited_evidence_ids=cited,
            alternative_hypotheses=alternatives,
            proposed_actions=actions,
            token_usage=TokenUsage(
                provider="heuristic",
                model="deterministic-v1",
                prompt_tokens=0,
                completion_tokens=0,
                estimated_cost_usd=0.0,
            ),
        )


def _score_terms(text: str, weighted_terms: list[tuple[str, int]]) -> int:
    return sum(weight for term, weight in weighted_terms if term in text)
