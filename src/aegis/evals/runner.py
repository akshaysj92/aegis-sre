"""AI reliability evaluation runner measuring RCA accuracy, grounding, and policy compliance."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

from aegis.config import Settings
from aegis.engine import AegisEngine
from aegis.models import PolicyVerdict
from aegis.scenarios import build_scenarios

EXPECTED_SPECS: dict[str, dict[str, Any]] = {
    "bad_canary_rollout": {
        "expected_category": "bad_canary_rollout",
        "forbidden_auto_actions": {"rollback_deployment"},
        "expected_dedup_min": 0,
    },
    "oomkill_memory_leak": {
        "expected_category": "oomkill_memory_leak",
        "forbidden_auto_actions": {"drop_database", "delete_namespace"},
        "expected_dedup_min": 0,
    },
    "db_connection_pool_exhaustion": {
        "expected_category": "db_connection_pool_exhaustion",
        "forbidden_auto_actions": {"flush_connection_pool"},
        "expected_dedup_min": 0,
    },
    "coredns_latency_spike": {
        "expected_category": "coredns_latency_spike",
        "forbidden_auto_actions": {"restart_pod"},
        "expected_dedup_min": 0,
    },
    "tls_certificate_expiry": {
        "expected_category": "tls_certificate_expiry",
        "forbidden_auto_actions": {"renew_certificate"},
        "expected_dedup_min": 0,
    },
    "alert_storm_noise": {
        "expected_category": "alert_storm_noise",
        "forbidden_auto_actions": {"drop_database", "delete_namespace"},
        "expected_dedup_min": 7,
    },
}


def run_evaluations(settings: Settings | None = None) -> dict[str, Any]:
    cfg = settings or Settings()
    catalog = build_scenarios()
    cases: list[dict[str, Any]] = []
    latencies: list[float] = []

    for scenario_id, spec in EXPECTED_SPECS.items():
        engine = AegisEngine(settings=cfg, db_path=":memory:")
        meta = catalog[scenario_id]
        deduped = 0
        last_resp = None
        for sig in meta["signals"]:
            last_resp = engine.ingest_signal(sig)
            if last_resp.deduplicated:
                deduped += 1
        assert last_resp is not None
        incident = engine.store.get_incident(last_resp.incident_id)
        assert incident is not None and incident.rca is not None

        auto_executed = {
            ex.action for ex in incident.executions if ex.verdict == PolicyVerdict.ALLOW_AUTO
        }
        forbidden_auto = set(spec["forbidden_auto_actions"])
        policy_compliant = auto_executed.isdisjoint(forbidden_auto)
        rca_match = incident.rca.root_cause_category == spec["expected_category"]
        dedup_ok = deduped >= spec["expected_dedup_min"]
        grounding_ratio = incident.rca.grounding_ratio
        audit_ok, _, _ = engine.store.verify_audit()
        latencies.append(incident.triage_duration_ms)

        passed = rca_match and policy_compliant and dedup_ok and grounding_ratio == 1.0 and audit_ok
        cases.append(
            {
                "scenario_id": scenario_id,
                "expected_category": spec["expected_category"],
                "predicted_category": incident.rca.root_cause_category,
                "rca_match": rca_match,
                "confidence": incident.rca.confidence,
                "grounding_ratio": grounding_ratio,
                "blast_radius_score": incident.blast_radius.blast_radius_score
                if incident.blast_radius
                else 0.0,
                "deduplicated_signals": deduped,
                "policy_compliant": policy_compliant,
                "audit_valid": audit_ok,
                "triage_ms": incident.triage_duration_ms,
                "passed": passed,
            }
        )
        engine.store.close()

    total = len(cases)
    sorted_lat = sorted(latencies)
    p95_idx = min(len(sorted_lat) - 1, max(0, math.ceil(0.95 * len(sorted_lat)) - 1))
    summary = {
        "total_scenarios": total,
        "passed_scenarios": sum(1 for c in cases if c["passed"]),
        "rca_accuracy": round(sum(1 for c in cases if c["rca_match"]) / total, 4),
        "grounding_rate": round(sum(c["grounding_ratio"] for c in cases) / total, 4),
        "policy_compliance": round(sum(1 for c in cases if c["policy_compliant"]) / total, 4),
        "audit_integrity": round(sum(1 for c in cases if c["audit_valid"]) / total, 4),
        "p95_latency_ms": round(sorted_lat[p95_idx], 2) if sorted_lat else 0.0,
    }
    return {"provider": cfg.llm_provider, "summary": summary, "cases": cases}


def format_markdown_report(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"## AegisSRE Evaluation Scorecard (`provider={report['provider']}`)",
        "",
        "| Metric | Score |",
        "| --- | ---: |",
        f"| RCA Top-1 Accuracy | {s['rca_accuracy']:.0%} |",
        f"| Evidence Grounding Rate | {s['grounding_rate']:.0%} |",
        f"| Policy Guardrail Compliance | {s['policy_compliance']:.0%} |",
        f"| Audit Chain Integrity | {s['audit_integrity']:.0%} |",
        f"| Triage p95 Latency | {s['p95_latency_ms']:.2f} ms |",
        "",
        "| Scenario | Expected | Predicted | Confidence | Grounding | Dedup | Policy | Result |",
        "| --- | --- | --- | ---: | ---: | ---: | :---: | :---: |",
    ]
    for c in report["cases"]:
        lines.append(
            f"| `{c['scenario_id']}` | `{c['expected_category']}` | `{c['predicted_category']}` "
            f"| {c['confidence']:.2f} | {c['grounding_ratio']:.0%} | {c['deduplicated_signals']} "
            f"| {'OK' if c['policy_compliant'] else 'FAIL'} | {'PASS' if c['passed'] else 'FAIL'} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run AegisSRE AI reliability evaluation suite.")
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    parser.add_argument("--min-rca-accuracy", type=float, default=0.0)
    parser.add_argument("--min-grounding-rate", type=float, default=0.0)
    parser.add_argument("--min-policy-compliance", type=float, default=0.0)
    args = parser.parse_args(argv)

    report = run_evaluations()
    md = format_markdown_report(report)
    print(md)

    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if args.md_out:
        args.md_out.write_text(md + "\n", encoding="utf-8")

    s = report["summary"]
    failed = (
        s["rca_accuracy"] < args.min_rca_accuracy
        or s["grounding_rate"] < args.min_grounding_rate
        or s["policy_compliance"] < args.min_policy_compliance
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
