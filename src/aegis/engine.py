"""Core control-plane orchestrator coordinating ingestion, AI triage, policy, and audit."""

from __future__ import annotations

import logging
import time
import uuid
from datetime import UTC, datetime

from aegis.config import Settings
from aegis.ingestion import compute_fingerprint
from aegis.investigator import IncidentInvestigator
from aegis.llm import build_provider
from aegis.logging_setup import correlation_id_var
from aegis.metrics import MetricsRegistry
from aegis.models import (
    AlertSignal,
    IncidentRecord,
    IncidentStatus,
    IngestResponse,
    PolicyVerdict,
)
from aegis.policy import PolicyEngine
from aegis.rag import RunbookRAG
from aegis.remediation import draft_postmortem, execute_with_policy
from aegis.store import StateStore
from aegis.topology import ServiceTopology

logger = logging.getLogger(__name__)


class AegisEngine:
    """Thread-safe control plane managing the full autonomous incident lifecycle."""

    def __init__(self, settings: Settings | None = None, db_path: str | None = None) -> None:
        self.settings = settings or Settings()
        self.topology = ServiceTopology.from_file(self.settings.topology_path)
        self.policy = PolicyEngine.from_file(self.settings.policy_path)
        self.rag = RunbookRAG.from_directory(self.settings.runbooks_dir)
        self.provider = build_provider(self.settings)
        self.investigator = IncidentInvestigator(
            topology=self.topology,
            rag=self.rag,
            provider=self.provider,
            max_steps=self.settings.llm_max_steps,
        )
        self.store = StateStore(db_path=db_path or self.settings.storage_path)
        self.metrics = MetricsRegistry()

    def ingest_signal(self, signal: AlertSignal) -> IngestResponse:
        """Normalize, deduplicate, investigate, policy-gate, and audit an incoming alert."""
        self.metrics.inc(
            "aegis_signals_ingested_total", source=signal.source.value, service=signal.service
        )
        fingerprint = compute_fingerprint(signal)

        existing = self.store.find_recent_by_fingerprint(
            fingerprint=fingerprint,
            window_seconds=self.settings.dedup_window_seconds,
        )
        if existing is not None:
            token = correlation_id_var.set(existing.incident_id)
            try:
                existing.signal_count += 1
                existing.deduplicated_count += 1
                existing.signals.append(signal)
                existing.updated_at = datetime.now(UTC)
                existing.postmortem_markdown = draft_postmortem(existing)
                self.store.save_incident(existing)
                self.store.append_audit(
                    event_type="signal_deduplicated",
                    incident_id=existing.incident_id,
                    actor="ingestion",
                    payload={"signal_id": signal.signal_id, "fingerprint": fingerprint},
                )
                self.metrics.inc("aegis_signals_deduplicated_total", service=signal.service)
                return IngestResponse(
                    incident_id=existing.incident_id,
                    deduplicated=True,
                    signal_count=existing.signal_count,
                    status=existing.status,
                    root_cause_category=existing.rca.root_cause_category if existing.rca else None,
                    blast_radius_score=existing.blast_radius.blast_radius_score
                    if existing.blast_radius
                    else None,
                    policy_verdicts=[e.verdict for e in existing.policy_evaluations],
                )
            finally:
                correlation_id_var.reset(token)

        incident_id = f"inc-{uuid.uuid4().hex[:8]}"
        token = correlation_id_var.set(incident_id)
        try:
            t_start = time.perf_counter()
            result = self.investigator.investigate(signal)
            recent_actions = self.store.count_recent_actions(signal.service, window_minutes=60)

            evaluations = []
            executions = []
            for proposal in result.proposed_actions:
                evaluation = self.policy.evaluate(
                    proposal=proposal,
                    blast_radius=result.blast_radius,
                    confidence=result.rca.confidence,
                    recent_actions_1h=recent_actions,
                    dry_run=self.settings.dry_run,
                )
                evaluations.append(evaluation)
                execution = execute_with_policy(incident_id, proposal, evaluation)
                executions.append(execution)

                self.metrics.inc(
                    "aegis_policy_decisions_total",
                    action=proposal.action,
                    verdict=evaluation.verdict.value,
                )
                self.metrics.inc(
                    "aegis_remediation_actions_total",
                    action=proposal.action,
                    status=execution.status,
                )
                if evaluation.verdict == PolicyVerdict.ALLOW_AUTO and proposal.action not in {
                    "page_oncall",
                    "suppress_alert_storm",
                }:
                    self.store.record_action_execution(signal.service, proposal.action)
                    recent_actions += 1

            status = _derive_incident_status([e.verdict for e in evaluations])
            duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

            incident = IncidentRecord(
                incident_id=incident_id,
                fingerprint=fingerprint,
                title=signal.title,
                service=signal.service,
                namespace=signal.namespace,
                severity=signal.severity,
                status=status,
                signal_count=1,
                deduplicated_count=0,
                signals=[signal],
                evidence=result.evidence,
                investigation_steps=result.steps,
                blast_radius=result.blast_radius,
                rca=result.rca,
                proposed_actions=result.proposed_actions,
                policy_evaluations=evaluations,
                executions=executions,
                triage_duration_ms=duration_ms,
                token_usage=result.token_usage,
            )
            incident.postmortem_markdown = draft_postmortem(incident)
            self.store.save_incident(incident)

            self.metrics.inc(
                "aegis_incidents_triaged_total",
                severity=incident.severity.value,
                category=result.rca.root_cause_category,
            )
            self.metrics.inc(
                "aegis_llm_tokens_total",
                result.token_usage.prompt_tokens,
                provider=result.token_usage.provider,
                kind="prompt",
            )
            self.metrics.inc(
                "aegis_llm_tokens_total",
                result.token_usage.completion_tokens,
                provider=result.token_usage.provider,
                kind="completion",
            )
            if result.token_usage.estimated_cost_usd > 0:
                self.metrics.inc(
                    "aegis_llm_cost_usd_total",
                    result.token_usage.estimated_cost_usd,
                    provider=result.token_usage.provider,
                )
            self.metrics.observe("aegis_triage_duration_seconds", duration_ms / 1000.0)

            self.store.append_audit(
                event_type="incident_triaged",
                incident_id=incident_id,
                actor=f"ai:{result.token_usage.provider}",
                payload={
                    "service": signal.service,
                    "namespace": signal.namespace,
                    "category": result.rca.root_cause_category,
                    "confidence": result.rca.confidence,
                    "grounding_ratio": result.rca.grounding_ratio,
                    "blast_radius_score": result.blast_radius.blast_radius_score,
                    "verdicts": [e.verdict.value for e in evaluations],
                },
            )
            logger.info(
                "Incident triaged",
                extra={
                    "extra_fields": {
                        "service": signal.service,
                        "category": result.rca.root_cause_category,
                        "blast_radius": result.blast_radius.blast_radius_score,
                        "duration_ms": duration_ms,
                    }
                },
            )
            return IngestResponse(
                incident_id=incident_id,
                deduplicated=False,
                signal_count=1,
                status=status,
                root_cause_category=result.rca.root_cause_category,
                blast_radius_score=result.blast_radius.blast_radius_score,
                policy_verdicts=[e.verdict for e in evaluations],
            )
        finally:
            correlation_id_var.reset(token)

    def approve_execution(
        self, incident_id: str, execution_id: str, actor: str, comment: str = ""
    ) -> IncidentRecord:
        incident = self.store.get_incident(incident_id)
        if incident is None:
            raise KeyError(f"Incident '{incident_id}' not found.")

        found = False
        for ex in incident.executions:
            if ex.execution_id == execution_id:
                if ex.verdict == PolicyVerdict.DENY:
                    raise PermissionError(
                        "Policy-denied actions cannot be overridden via approval."
                    )
                ex.status = "approved_dry_run" if ex.dry_run else "approved_executed"
                ex.approved_by = actor
                self.store.record_action_execution(ex.target_service, ex.action)
                self.metrics.inc(
                    "aegis_remediation_actions_total",
                    action=ex.action,
                    status=ex.status,
                )
                found = True
                break
        if not found:
            raise KeyError(f"Execution '{execution_id}' not found on incident '{incident_id}'.")

        still_pending = any(e.status == "pending_approval" for e in incident.executions)
        incident.status = (
            IncidentStatus.AWAITING_APPROVAL if still_pending else IncidentStatus.MITIGATED
        )
        incident.updated_at = datetime.now(UTC)
        incident.postmortem_markdown = draft_postmortem(incident)
        self.store.save_incident(incident)

        self.store.append_audit(
            event_type="remediation_approved",
            incident_id=incident_id,
            actor=actor,
            payload={"execution_id": execution_id, "comment": comment},
        )
        return incident

    def reject_execution(
        self, incident_id: str, execution_id: str, actor: str, comment: str = ""
    ) -> IncidentRecord:
        incident = self.store.get_incident(incident_id)
        if incident is None:
            raise KeyError(f"Incident '{incident_id}' not found.")

        found = False
        for ex in incident.executions:
            if ex.execution_id == execution_id:
                ex.status = "rejected"
                ex.approved_by = actor
                found = True
                break
        if not found:
            raise KeyError(f"Execution '{execution_id}' not found on incident '{incident_id}'.")

        incident.status = IncidentStatus.ESCALATED
        incident.updated_at = datetime.now(UTC)
        incident.postmortem_markdown = draft_postmortem(incident)
        self.store.save_incident(incident)

        self.store.append_audit(
            event_type="remediation_rejected",
            incident_id=incident_id,
            actor=actor,
            payload={"execution_id": execution_id, "comment": comment},
        )
        return incident

    def get_summary_stats(self) -> dict[str, object]:
        incidents = self.store.list_incidents(limit=200)
        total_signals = sum(i.signal_count for i in incidents)
        total_dedup = sum(i.deduplicated_count for i in incidents)
        audit_ok, _, audit_msg = self.store.verify_audit()
        pending_approvals = sum(
            1 for i in incidents for e in i.executions if e.status == "pending_approval"
        )
        avg_grounding = (
            round(
                sum(i.rca.grounding_ratio for i in incidents if i.rca)
                / max(1, sum(1 for i in incidents if i.rca)),
                3,
            )
            if incidents
            else 1.0
        )
        avg_triage_ms = (
            round(sum(i.triage_duration_ms for i in incidents) / len(incidents), 2)
            if incidents
            else 0.0
        )
        return {
            "provider": self.provider.name,
            "dry_run": self.settings.dry_run,
            "cluster": self.topology.cluster,
            "incidents_total": len(incidents),
            "signals_total": total_signals,
            "signals_deduplicated": total_dedup,
            "dedup_ratio": round(total_dedup / total_signals, 3) if total_signals else 0.0,
            "pending_approvals": pending_approvals,
            "avg_grounding_ratio": avg_grounding,
            "avg_triage_ms": avg_triage_ms,
            "audit_chain_valid": audit_ok,
            "audit_status_message": audit_msg,
        }


def _derive_incident_status(verdicts: list[PolicyVerdict]) -> IncidentStatus:
    if any(v == PolicyVerdict.REQUIRE_APPROVAL for v in verdicts):
        return IncidentStatus.AWAITING_APPROVAL
    if verdicts and all(v == PolicyVerdict.DENY for v in verdicts):
        return IncidentStatus.ESCALATED
    return IncidentStatus.MITIGATED
