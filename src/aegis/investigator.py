"""Bounded ReAct investigation loop with anti-hallucination citation verification."""

from __future__ import annotations

import time
from dataclasses import dataclass

from aegis.llm.base import LLMProvider
from aegis.models import (
    AlertSignal,
    BlastRadiusReport,
    EvidenceItem,
    InvestigationStep,
    ProposedAction,
    RCAHypothesis,
    TokenUsage,
)
from aegis.rag import RunbookRAG
from aegis.topology import ServiceTopology


@dataclass
class InvestigationResult:
    evidence: list[EvidenceItem]
    steps: list[InvestigationStep]
    blast_radius: BlastRadiusReport
    rca: RCAHypothesis
    proposed_actions: list[ProposedAction]
    token_usage: TokenUsage


class IncidentInvestigator:
    """Runs bounded, auditable SRE investigation tools before calling the reasoning model."""

    def __init__(
        self,
        topology: ServiceTopology,
        rag: RunbookRAG,
        provider: LLMProvider,
        max_steps: int = 6,
    ) -> None:
        self.topology = topology
        self.rag = rag
        self.provider = provider
        self.max_steps = max(3, max_steps)

    def investigate(self, signal: AlertSignal) -> InvestigationResult:
        evidence: list[EvidenceItem] = []
        steps: list[InvestigationStep] = []

        # Step 1: Ingest primary telemetry signal
        t0 = time.perf_counter()
        sig_ev = EvidenceItem(
            evidence_id="ev-signal-1",
            kind="alert",
            source=signal.source.value,
            summary=f"{signal.severity.value.upper()} on {signal.namespace}/{signal.service}: {signal.title}",
            data={
                "metric_name": signal.metric_name,
                "error_rate": signal.error_rate,
                "latency_p99_ms": signal.latency_p99_ms,
                "labels": signal.labels,
            },
        )
        evidence.append(sig_ev)
        steps.append(
            InvestigationStep(
                step=1,
                tool="collect_alert_context",
                rationale="Normalize primary alert telemetry and labels.",
                observation_summary=sig_ev.summary,
                evidence_ids=[sig_ev.evidence_id],
                duration_ms=_ms_since(t0),
            )
        )

        # Step 2: Traverse dependency DAG for blast radius & SLO error-budget burn
        t0 = time.perf_counter()
        blast = self.topology.compute_blast_radius(
            service=signal.service,
            severity=signal.severity,
            error_rate=signal.error_rate,
            default_namespace=signal.namespace,
        )
        topo_ev = EvidenceItem(
            evidence_id="ev-topology-1",
            kind="topology",
            source="service-topology-dag",
            summary=(
                f"Blast radius {blast.blast_radius_score}/100 ({blast.tier}, "
                f"{blast.impacted_services_count} services impacted, "
                f"burn={blast.estimated_error_budget_burn}x SLO budget)."
            ),
            data=blast.model_dump(mode="json"),
        )
        evidence.append(topo_ev)
        steps.append(
            InvestigationStep(
                step=2,
                tool="compute_blast_radius",
                rationale="Identify transitive upstream callers and error-budget burn rate.",
                observation_summary=topo_ev.summary,
                evidence_ids=[topo_ev.evidence_id],
                duration_ms=_ms_since(t0),
            )
        )

        # Step 3: Inspect correlated logs and deployment diffs if present
        if len(steps) < self.max_steps and signal.logs:
            t0 = time.perf_counter()
            log_ev = EvidenceItem(
                evidence_id="ev-logs-1",
                kind="log",
                source="pod-logs",
                summary=f"Captured {len(signal.logs)} anomalous log line(s): {signal.logs[0][:140]}",
                data={"lines": signal.logs[:10]},
            )
            evidence.append(log_ev)
            steps.append(
                InvestigationStep(
                    step=len(steps) + 1,
                    tool="inspect_correlated_logs",
                    rationale="Scan error logs for OOM, DNS, TLS, pool exhaustion, or exception traces.",
                    observation_summary=log_ev.summary,
                    evidence_ids=[log_ev.evidence_id],
                    duration_ms=_ms_since(t0),
                )
            )

        if len(steps) < self.max_steps and signal.recent_change:
            t0 = time.perf_counter()
            diff_ev = EvidenceItem(
                evidence_id="ev-deploy-1",
                kind="deployment_diff",
                source="argocd-gitops",
                summary=(
                    f"Recent change detected: {signal.recent_change.get('previous_revision', '?')} "
                    f"-> {signal.recent_change.get('new_revision', '?')} "
                    f"({signal.recent_change.get('author', 'ci-bot')})"
                ),
                data=signal.recent_change,
            )
            evidence.append(diff_ev)
            steps.append(
                InvestigationStep(
                    step=len(steps) + 1,
                    tool="inspect_recent_rollout",
                    rationale="Correlate incident onset against ArgoCD / GitOps deployment revisions.",
                    observation_summary=diff_ev.summary,
                    evidence_ids=[diff_ev.evidence_id],
                    duration_ms=_ms_since(t0),
                )
            )

        # Step 4: Hybrid BM25+TF-IDF runbook retrieval
        matched_runbooks: list[str] = []
        if len(steps) < self.max_steps:
            t0 = time.perf_counter()
            query = " ".join(
                [signal.service, signal.title, signal.summary, signal.metric_name, *signal.logs[:4]]
            )
            hits = self.rag.retrieve(query, top_k=2)
            rb_ids: list[str] = []
            for idx, hit in enumerate(hits, start=1):
                matched_runbooks.append(hit.doc_id)
                ev = EvidenceItem(
                    evidence_id=f"ev-runbook-{idx}",
                    kind="runbook",
                    source=hit.doc_id,
                    summary=f"Runbook '{hit.title}' (score={hit.score}): {hit.excerpt}",
                    data={"doc_id": hit.doc_id, "title": hit.title, "score": hit.score},
                )
                evidence.append(ev)
                rb_ids.append(ev.evidence_id)
            steps.append(
                InvestigationStep(
                    step=len(steps) + 1,
                    tool="retrieve_runbooks_rag",
                    rationale="Ground hypotheses and remediation against curated SRE runbooks.",
                    observation_summary=(
                        f"Matched {len(hits)} runbook(s): {', '.join(matched_runbooks) or 'none'}."
                    ),
                    evidence_ids=rb_ids,
                    duration_ms=_ms_since(t0),
                )
            )

        # Final Step: Synthesize structured RCA via LLM provider + grounding check
        t0 = time.perf_counter()
        draft = self.provider.synthesize(
            signal=signal,
            blast_radius=blast,
            evidence=evidence,
            context={"matched_runbooks": matched_runbooks},
        )
        valid_ids = {e.evidence_id for e in evidence}
        kept_citations = [cid for cid in draft.cited_evidence_ids if cid in valid_ids]
        dropped_citations = [cid for cid in draft.cited_evidence_ids if cid not in valid_ids]
        total_cited = len(draft.cited_evidence_ids)
        grounding_ratio = (len(kept_citations) / total_cited) if total_cited > 0 else 1.0

        # Penalize confidence if the LLM fabricated non-existent evidence citations
        adjusted_confidence = round(draft.confidence * (0.65 + 0.35 * grounding_ratio), 3)

        rca = RCAHypothesis(
            root_cause_category=draft.root_cause_category,
            summary=draft.summary,
            confidence=adjusted_confidence,
            cited_evidence_ids=kept_citations,
            invalid_citations_dropped=dropped_citations,
            alternative_hypotheses=draft.alternative_hypotheses,
            grounding_ratio=round(grounding_ratio, 3),
            matched_runbooks=matched_runbooks,
        )
        steps.append(
            InvestigationStep(
                step=len(steps) + 1,
                tool="synthesize_rca_and_verify_citations",
                rationale="Generate schema-validated RCA and drop ungrounded citations.",
                observation_summary=(
                    f"Category={rca.root_cause_category}, confidence={rca.confidence:.2f}, "
                    f"grounding={rca.grounding_ratio:.0%}, dropped={len(dropped_citations)}."
                ),
                evidence_ids=kept_citations,
                duration_ms=_ms_since(t0),
            )
        )

        return InvestigationResult(
            evidence=evidence,
            steps=steps,
            blast_radius=blast,
            rca=rca,
            proposed_actions=draft.proposed_actions,
            token_usage=draft.token_usage,
        )


def _ms_since(start: float) -> float:
    return round((time.perf_counter() - start) * 1000.0, 2)
