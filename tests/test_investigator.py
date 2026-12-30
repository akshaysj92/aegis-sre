from pathlib import Path
from typing import Any

from aegis.investigator import IncidentInvestigator
from aegis.llm.base import InvestigationDraft
from aegis.models import AlertSignal, BlastRadiusReport, EvidenceItem, Severity
from aegis.rag import RunbookRAG
from aegis.topology import ServiceTopology

ROOT = Path(__file__).resolve().parents[1]


class _HallucinatingProvider:
    name = "fake-hallucinator"

    def synthesize(
        self,
        signal: AlertSignal,
        blast_radius: BlastRadiusReport,
        evidence: list[EvidenceItem],
        context: dict[str, Any],
    ) -> InvestigationDraft:
        return InvestigationDraft(
            root_cause_category="bad_canary_rollout",
            summary="Fake LLM citing one real and one fabricated evidence ID.",
            confidence=0.90,
            cited_evidence_ids=["ev-signal-1", "ev-invented-999"],
        )


def test_investigator_drops_hallucinated_citations_and_penalizes_confidence() -> None:
    topo = ServiceTopology.from_file(ROOT / "config" / "topology.yaml")
    rag = RunbookRAG.from_directory(ROOT / "runbooks")
    inv = IncidentInvestigator(topology=topo, rag=rag, provider=_HallucinatingProvider())

    signal = AlertSignal(
        signal_id="s1",
        service="order-service",
        namespace="commerce",
        severity=Severity.HIGH,
        title="5xx spike after canary rollout",
        summary="error spike",
    )
    res = inv.investigate(signal)
    assert res.rca.cited_evidence_ids == ["ev-signal-1"]
    assert res.rca.invalid_citations_dropped == ["ev-invented-999"]
    assert res.rca.grounding_ratio == 0.5
    assert res.rca.confidence < 0.90
