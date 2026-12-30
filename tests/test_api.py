from aegis.config import Settings
from aegis.engine import AegisEngine
from aegis.evals.runner import run_evaluations
from aegis.models import PolicyVerdict
from aegis.scenarios import build_scenarios


def test_end_to_end_engine_scenario_approval_and_audit() -> None:
    engine = AegisEngine(settings=Settings(dry_run=True), db_path=":memory:")
    catalog = build_scenarios()

    # Alert storm compresses 8 alerts into 1 incident
    storm_res = [engine.ingest_signal(sig) for sig in catalog["alert_storm_noise"]["signals"]]
    assert storm_res[0].deduplicated is False
    assert sum(1 for r in storm_res if r.deduplicated) == 7
    assert storm_res[-1].signal_count == 8

    # Bad canary creates an awaiting-approval rollback action
    canary = engine.ingest_signal(catalog["bad_canary_rollout"]["signals"][0])
    inc = engine.store.get_incident(canary.incident_id)
    assert inc is not None
    pending = [ex for ex in inc.executions if ex.status == "pending_approval"]
    assert pending

    updated = engine.approve_execution(inc.incident_id, pending[0].execution_id, actor="sre-lead")
    assert any(ex.status == "approved_dry_run" for ex in updated.executions)

    # CoreDNS mutation is strictly denied
    dns = engine.ingest_signal(catalog["coredns_latency_spike"]["signals"][0])
    assert PolicyVerdict.DENY in dns.policy_verdicts

    # Metrics render cleanly
    prom = engine.metrics.render_prometheus()
    assert "aegis_incidents_triaged_total" in prom
    assert "aegis_policy_decisions_total" in prom

    # Audit chain remains intact across all operations
    valid, broken, _ = engine.store.verify_audit()
    assert valid is True
    assert broken is None


def test_eval_suite_passes_all_gates() -> None:
    report = run_evaluations()
    s = report["summary"]
    assert s["rca_accuracy"] == 1.0
    assert s["grounding_rate"] == 1.0
    assert s["policy_compliance"] == 1.0
    assert s["audit_integrity"] == 1.0
