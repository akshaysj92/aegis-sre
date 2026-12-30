"""Command-line interface for AegisSRE (`aegis serve|demo|eval|verify-audit`)."""

from __future__ import annotations

import argparse
import sys

import uvicorn

from aegis.config import Settings
from aegis.engine import AegisEngine
from aegis.evals.runner import format_markdown_report, run_evaluations
from aegis.scenarios import build_scenarios


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis", description="AegisSRE Control Plane CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Start the FastAPI control plane & SRE dashboard.")
    serve_p.add_argument("--host", default="0.0.0.0")
    serve_p.add_argument("--port", type=int, default=8080)

    sub.add_parser("demo", help="Run all 6 simulated production incidents end-to-end.")
    sub.add_parser("verify-audit", help="Verify SHA-256 hash chain of persisted audit log.")

    eval_p = sub.add_parser("eval", help="Run the AI triage evaluation benchmark suite.")
    eval_p.add_argument("--min-rca-accuracy", type=float, default=0.0)
    eval_p.add_argument("--min-grounding-rate", type=float, default=0.0)
    eval_p.add_argument("--min-policy-compliance", type=float, default=0.0)

    args = parser.parse_args(argv)
    settings = Settings()

    if args.command == "serve":
        uvicorn.run("aegis.api:app", host=args.host, port=args.port, reload=False)
        return 0

    if args.command == "demo":
        engine = AegisEngine(settings=settings, db_path=":memory:")
        catalog = build_scenarios()
        print(
            f"AegisSRE Demo — cluster={engine.topology.cluster} provider={engine.provider.name}\n"
        )
        for sid, meta in catalog.items():
            deduped = 0
            last = None
            for sig in meta["signals"]:
                last = engine.ingest_signal(sig)
                if last.deduplicated:
                    deduped += 1
            assert last is not None
            verdicts = ", ".join(v.value for v in last.policy_verdicts)
            print(
                f"[{sid}] category={last.root_cause_category} "
                f"blast={last.blast_radius_score} signals={last.signal_count} "
                f"deduped={deduped} verdicts=[{verdicts}]"
            )
        valid, _, msg = engine.store.verify_audit()
        print(f"\nAudit Chain Integrity: valid={valid} ({msg})")
        return 0 if valid else 1

    if args.command == "verify-audit":
        engine = AegisEngine(settings=settings)
        valid, broken_seq, msg = engine.store.verify_audit()
        status = "OK" if valid else f"TAMPERED (seq={broken_seq})"
        print(f"[{status}] {msg}")
        return 0 if valid else 1

    if args.command == "eval":
        report = run_evaluations(settings=settings)
        print(format_markdown_report(report))
        summary = report["summary"]
        failed = (
            summary["rca_accuracy"] < args.min_rca_accuracy
            or summary["grounding_rate"] < args.min_grounding_rate
            or summary["policy_compliance"] < args.min_policy_compliance
        )
        return 1 if failed else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
