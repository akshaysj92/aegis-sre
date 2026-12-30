"""Core Pydantic domain models for AegisSRE."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class IncidentStatus(StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    AWAITING_APPROVAL = "awaiting_approval"
    MITIGATED = "mitigated"
    ESCALATED = "escalated"
    RESOLVED = "resolved"


class PolicyVerdict(StrEnum):
    ALLOW_AUTO = "ALLOW_AUTO"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SignalSource(StrEnum):
    ALERTMANAGER = "alertmanager"
    KUBERNETES = "kubernetes"
    OPENTELEMETRY = "opentelemetry"
    ARGOCD = "argocd"
    SYNTHETIC = "synthetic"


class AlertSignal(BaseModel):
    """Normalized alert or telemetry signal from any observability source."""

    signal_id: str
    source: SignalSource = SignalSource.ALERTMANAGER
    service: str
    namespace: str = "default"
    severity: Severity = Severity.MEDIUM
    title: str
    summary: str
    metric_name: str = ""
    metric_value: float | None = None
    error_rate: float | None = None
    latency_p99_ms: float | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    logs: list[str] = Field(default_factory=list)
    recent_change: dict[str, Any] | None = None
    timestamp: datetime = Field(default_factory=utc_now)


class EvidenceItem(BaseModel):
    """Verifiable piece of evidence collected during bounded investigation."""

    evidence_id: str
    kind: str  # alert | log | deployment_diff | topology | runbook | error_budget
    source: str
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)


class InvestigationStep(BaseModel):
    """Single step in the bounded ReAct investigation trace."""

    step: int
    tool: str
    rationale: str
    observation_summary: str
    evidence_ids: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0


class BlastRadiusReport(BaseModel):
    """Computed upstream/downstream service impact."""

    root_service: str
    namespace: str
    tier: str
    customer_facing: bool
    upstream_impacted: list[str] = Field(default_factory=list)
    downstream_dependencies: list[str] = Field(default_factory=list)
    impacted_services_count: int = 1
    blast_radius_score: float = Field(ge=0.0, le=100.0)
    estimated_error_budget_burn: float = Field(ge=0.0)
    owner: str = "platform"


class ProposedAction(BaseModel):
    """Candidate remediation action proposed by the AI investigator."""

    action: str
    target_service: str
    namespace: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    rationale: str
    expected_effect: str


class PolicyEvaluation(BaseModel):
    """Deterministic verdict returned by the Policy-as-Code guardrail engine."""

    action: str
    risk_level: RiskLevel
    verdict: PolicyVerdict
    reasons: list[str] = Field(default_factory=list)
    guardrails_checked: list[str] = Field(default_factory=list)
    dry_run: bool = True


class RemediationExecution(BaseModel):
    """Execution artifact including GitOps patch diff and approval state."""

    execution_id: str
    incident_id: str
    action: str
    target_service: str
    namespace: str
    verdict: PolicyVerdict
    status: str  # dry_run_executed | pending_approval | approved_executed | rejected | denied
    dry_run: bool = True
    gitops_patch: str = ""
    approved_by: str | None = None
    executed_at: datetime = Field(default_factory=utc_now)


class RCAHypothesis(BaseModel):
    """Structured, citation-grounded root cause analysis."""

    root_cause_category: str
    summary: str
    confidence: float = Field(ge=0.0, le=1.0)
    cited_evidence_ids: list[str] = Field(default_factory=list)
    invalid_citations_dropped: list[str] = Field(default_factory=list)
    alternative_hypotheses: list[str] = Field(default_factory=list)
    grounding_ratio: float = Field(ge=0.0, le=1.0, default=1.0)
    matched_runbooks: list[str] = Field(default_factory=list)


class TokenUsage(BaseModel):
    provider: str = "heuristic"
    model: str = "deterministic-v1"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0


class IncidentRecord(BaseModel):
    """Complete lifecycle record for a triaged incident."""

    incident_id: str
    fingerprint: str
    title: str
    service: str
    namespace: str
    severity: Severity
    status: IncidentStatus = IncidentStatus.OPEN
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    signal_count: int = 1
    deduplicated_count: int = 0
    signals: list[AlertSignal] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    investigation_steps: list[InvestigationStep] = Field(default_factory=list)
    blast_radius: BlastRadiusReport | None = None
    rca: RCAHypothesis | None = None
    proposed_actions: list[ProposedAction] = Field(default_factory=list)
    policy_evaluations: list[PolicyEvaluation] = Field(default_factory=list)
    executions: list[RemediationExecution] = Field(default_factory=list)
    postmortem_markdown: str = ""
    triage_duration_ms: float = 0.0
    token_usage: TokenUsage = Field(default_factory=TokenUsage)


class AuditEntry(BaseModel):
    """Immutable SHA-256 hash-chained audit ledger entry."""

    seq: int
    timestamp: datetime = Field(default_factory=utc_now)
    event_type: str
    incident_id: str
    actor: str
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str


class ApprovalRequest(BaseModel):
    actor: str = Field(min_length=2, max_length=120)
    comment: str = Field(default="", max_length=500)


class IngestResponse(BaseModel):
    incident_id: str
    deduplicated: bool
    signal_count: int
    status: IncidentStatus
    root_cause_category: str | None = None
    blast_radius_score: float | None = None
    policy_verdicts: list[PolicyVerdict] = Field(default_factory=list)
