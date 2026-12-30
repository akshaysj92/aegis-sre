"""FastAPI control plane exposing webhooks, REST APIs, Prometheus metrics, and SRE dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import FileResponse, PlainTextResponse

from aegis import __version__
from aegis.config import Settings
from aegis.engine import AegisEngine
from aegis.evals.runner import run_evaluations
from aegis.ingestion import normalize_alertmanager_payload
from aegis.logging_setup import configure_logging
from aegis.models import AlertSignal, ApprovalRequest, IngestResponse
from aegis.scenarios import build_scenarios

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(engine: AegisEngine | None = None, settings: Settings | None = None) -> FastAPI:
    cfg = settings or (engine.settings if engine else Settings())
    configure_logging(cfg.log_level, cfg.log_format)
    ctl = engine or AegisEngine(settings=cfg)

    app = FastAPI(
        title="AegisSRE Control Plane",
        version=__version__,
        description=(
            "Autonomous Kubernetes incident triage, blast-radius analysis, "
            "and policy-gated remediation engine."
        ),
    )
    app.state.engine = ctl

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz")
    def readyz() -> dict[str, Any]:
        valid, _, msg = ctl.store.verify_audit()
        return {
            "status": "ready" if valid else "degraded",
            "provider": ctl.provider.name,
            "services_indexed": len(ctl.topology.nodes),
            "runbooks_indexed": len(ctl.rag.chunks),
            "audit_chain": msg,
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> Response:
        return PlainTextResponse(
            content=ctl.metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/api/v1/stats")
    def stats() -> dict[str, Any]:
        return ctl.get_summary_stats()

    @app.get("/api/v1/topology")
    def topology() -> dict[str, Any]:
        return ctl.topology.to_graph_dict()

    @app.get("/api/v1/scenarios")
    def list_scenarios() -> list[dict[str, Any]]:
        catalog = build_scenarios()
        return [
            {
                "id": sid,
                "label": meta["label"],
                "description": meta["description"],
                "signal_count": len(meta["signals"]),
            }
            for sid, meta in catalog.items()
        ]

    @app.post("/api/v1/scenarios/{scenario_id}/trigger")
    def trigger_scenario(scenario_id: str) -> dict[str, Any]:
        catalog = build_scenarios()
        if scenario_id not in catalog:
            raise HTTPException(status_code=404, detail=f"Unknown scenario '{scenario_id}'.")
        responses = [
            ctl.ingest_signal(sig).model_dump(mode="json")
            for sig in catalog[scenario_id]["signals"]
        ]
        return {
            "scenario_id": scenario_id,
            "ingested_signals": len(responses),
            "deduplicated_signals": sum(1 for r in responses if r["deduplicated"]),
            "results": responses,
        }

    @app.post("/api/v1/alerts/ingest", response_model=IngestResponse)
    def ingest_alert(signal: AlertSignal) -> IngestResponse:
        return ctl.ingest_signal(signal)

    @app.post("/api/v1/webhooks/alertmanager")
    def alertmanager_webhook(payload: dict[str, Any]) -> dict[str, Any]:
        signals = normalize_alertmanager_payload(payload)
        results = [ctl.ingest_signal(sig).model_dump(mode="json") for sig in signals]
        return {"received": len(signals), "results": results}

    @app.get("/api/v1/incidents")
    def list_incidents(limit: int = 50) -> list[dict[str, Any]]:
        return [inc.model_dump(mode="json") for inc in ctl.store.list_incidents(limit=limit)]

    @app.get("/api/v1/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict[str, Any]:
        inc = ctl.store.get_incident(incident_id)
        if inc is None:
            raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
        return inc.model_dump(mode="json")

    @app.post("/api/v1/incidents/{incident_id}/executions/{execution_id}/approve")
    def approve(incident_id: str, execution_id: str, req: ApprovalRequest) -> dict[str, Any]:
        try:
            updated = ctl.approve_execution(incident_id, execution_id, req.actor, req.comment)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return updated.model_dump(mode="json")

    @app.post("/api/v1/incidents/{incident_id}/executions/{execution_id}/reject")
    def reject(incident_id: str, execution_id: str, req: ApprovalRequest) -> dict[str, Any]:
        try:
            updated = ctl.reject_execution(incident_id, execution_id, req.actor, req.comment)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return updated.model_dump(mode="json")

    @app.get("/api/v1/audit")
    def list_audit(limit: int = 200) -> dict[str, Any]:
        entries = ctl.store.list_audit(limit=limit)
        valid, broken_seq, message = ctl.store.verify_audit()
        return {
            "valid": valid,
            "broken_seq": broken_seq,
            "message": message,
            "entries": [e.model_dump(mode="json") for e in entries],
        }

    @app.get("/api/v1/evals/run")
    def run_eval_api() -> dict[str, Any]:
        return run_evaluations(settings=cfg)

    return app


app = create_app()
