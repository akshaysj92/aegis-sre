from datetime import UTC, datetime
from pathlib import Path

from aegis.models import BlastRadiusReport, PolicyVerdict, ProposedAction
from aegis.policy import PolicyEngine

POLICY_PATH = Path(__file__).resolve().parents[1] / "config" / "policies.yaml"


def _blast(tier: str = "tier-1", score: float = 25.0, ns: str = "commerce") -> BlastRadiusReport:
    return BlastRadiusReport(
        root_service="svc",
        namespace=ns,
        tier=tier,
        customer_facing=False,
        blast_radius_score=score,
        estimated_error_budget_burn=2.0,
    )


def test_destructive_action_is_always_denied() -> None:
    engine = PolicyEngine.from_file(POLICY_PATH)
    prop = ProposedAction(
        action="drop_database",
        target_service="postgres-orders",
        namespace="commerce",
        rationale="bad test",
        expected_effect="none",
    )
    res = engine.evaluate(prop, _blast(), confidence=0.99)
    assert res.verdict == PolicyVerdict.DENY


def test_protected_namespace_denies_mutation_but_allows_paging() -> None:
    engine = PolicyEngine.from_file(POLICY_PATH)
    restart = ProposedAction(
        action="restart_pod",
        target_service="coredns",
        namespace="kube-system",
        rationale="dns slow",
        expected_effect="restart",
    )
    page = ProposedAction(
        action="page_oncall",
        target_service="coredns",
        namespace="kube-system",
        rationale="dns slow",
        expected_effect="page",
    )
    assert (
        engine.evaluate(restart, _blast(tier="tier-0", ns="kube-system"), 0.95).verdict
        == PolicyVerdict.DENY
    )
    assert (
        engine.evaluate(page, _blast(tier="tier-0", ns="kube-system"), 0.95).verdict
        == PolicyVerdict.ALLOW_AUTO
    )


def test_high_blast_radius_and_cooldown_require_approval() -> None:
    engine = PolicyEngine.from_file(POLICY_PATH)
    prop = ProposedAction(
        action="freeze_canary",
        target_service="order-service",
        namespace="commerce",
        rationale="canary bad",
        expected_effect="pause",
    )
    ok = engine.evaluate(prop, _blast(score=30.0), confidence=0.9, recent_actions_1h=0)
    high_br = engine.evaluate(prop, _blast(score=80.0), confidence=0.9, recent_actions_1h=0)
    cooldown = engine.evaluate(prop, _blast(score=30.0), confidence=0.9, recent_actions_1h=2)
    low_conf = engine.evaluate(
        prop, _blast(score=30.0), confidence=0.5, now_utc=datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    )
    assert ok.verdict == PolicyVerdict.ALLOW_AUTO
    assert high_br.verdict == PolicyVerdict.REQUIRE_APPROVAL
    assert cooldown.verdict == PolicyVerdict.REQUIRE_APPROVAL
    assert low_conf.verdict == PolicyVerdict.REQUIRE_APPROVAL
