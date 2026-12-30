"""GitOps patch generator, dry-run executor, and blameless postmortem drafter."""

from __future__ import annotations

import uuid

from aegis.models import (
    IncidentRecord,
    PolicyEvaluation,
    PolicyVerdict,
    ProposedAction,
    RemediationExecution,
)


def generate_gitops_patch(action: ProposedAction) -> str:
    """Produce a realistic Kubernetes / ArgoCD GitOps unified diff for review."""
    svc = action.target_service
    ns = action.namespace
    path = f"gitops/apps/{ns}/{svc}/kustomization.yaml"

    if action.action == "rollback_deployment":
        old_rev = action.parameters.get("from_revision", "v2.5.0-canary")
        new_rev = action.parameters.get("target_revision", "v2.4.1")
        return (
            f"--- a/{path}\n"
            f"+++ b/{path}\n"
            f"@@ -8,4 +8,4 @@\n"
            f" images:\n"
            f"   - name: ghcr.io/acme/{svc}\n"
            f"-    newTag: {old_rev}\n"
            f"+    newTag: {new_rev}\n"
        )
    if action.action == "freeze_canary":
        return (
            f"--- a/gitops/apps/{ns}/{svc}/rollout.yaml\n"
            f"+++ b/gitops/apps/{ns}/{svc}/rollout.yaml\n"
            f"@@ -14,2 +14,3 @@\n"
            f"   strategy:\n"
            f"     canary:\n"
            f"+      paused: true  # AegisSRE auto-guardrail\n"
        )
    if action.action == "scale_replicas":
        delta = int(action.parameters.get("replica_delta", 2))
        return (
            f"--- a/gitops/apps/{ns}/{svc}/deployment.yaml\n"
            f"+++ b/gitops/apps/{ns}/{svc}/deployment.yaml\n"
            f"@@ -6,2 +6,2 @@\n"
            f" spec:\n"
            f"-  replicas: 4\n"
            f"+  replicas: {4 + delta}  # +{delta} temporary headroom\n"
        )
    if action.action == "renew_certificate":
        return (
            f"--- a/gitops/apps/{ns}/{svc}/certificate.yaml\n"
            f"+++ b/gitops/apps/{ns}/{svc}/certificate.yaml\n"
            f"@@ -4,3 +4,5 @@\n"
            f" metadata:\n"
            f"   name: {svc}-tls\n"
            f"+  annotations:\n"
            f'+    cert-manager.io/force-renewal: "true"\n'
        )
    if action.action == "restart_pod":
        return f"# kubectl rollout restart deployment/{svc} -n {ns}\n"
    if action.action == "flush_connection_pool":
        return f"# pgbouncer RELOAD / graceful drain for service={svc} namespace={ns}\n"
    if action.action == "suppress_alert_storm":
        return f"# Alertmanager silence/grouping window={action.parameters.get('window_seconds', 300)}s for {ns}/{svc}\n"
    return f"# Escalation dispatched for {ns}/{svc} (action={action.action})\n"


def execute_with_policy(
    incident_id: str,
    action: ProposedAction,
    evaluation: PolicyEvaluation,
) -> RemediationExecution:
    """Translate a policy verdict into a dry-run execution, pending approval, or denial."""
    patch = generate_gitops_patch(action)
    if evaluation.verdict == PolicyVerdict.DENY:
        status = "denied"
    elif evaluation.verdict == PolicyVerdict.REQUIRE_APPROVAL:
        status = "pending_approval"
    else:
        status = "dry_run_executed" if evaluation.dry_run else "executed"

    return RemediationExecution(
        execution_id=f"exec-{uuid.uuid4().hex[:8]}",
        incident_id=incident_id,
        action=action.action,
        target_service=action.target_service,
        namespace=action.namespace,
        verdict=evaluation.verdict,
        status=status,
        dry_run=evaluation.dry_run,
        gitops_patch=patch,
    )


def draft_postmortem(incident: IncidentRecord) -> str:
    """Generate a blameless SRE postmortem Markdown draft from verified evidence."""
    rca = incident.rca
    blast = incident.blast_radius
    lines = [
        f"# Postmortem Draft: {incident.title}",
        "",
        f"- **Incident ID**: `{incident.incident_id}`",
        f"- **Service**: `{incident.namespace}/{incident.service}` ({blast.tier if blast else 'unknown'})",
        f"- **Severity**: `{incident.severity.value.upper()}`",
        f"- **Status**: `{incident.status.value}`",
        f"- **Signals Correlated**: {incident.signal_count} (deduplicated: {incident.deduplicated_count})",
        f"- **Blast Radius Score**: {blast.blast_radius_score if blast else 'N/A'}/100",
        f"- **Estimated Error-Budget Burn**: {blast.estimated_error_budget_burn if blast else 'N/A'}x",
        "",
        "## Root Cause Summary",
        rca.summary if rca else "Pending investigation.",
        "",
        f"- **Category**: `{rca.root_cause_category if rca else 'unknown'}`",
        f"- **Confidence**: {rca.confidence:.0%}" if rca else "- **Confidence**: N/A",
        f"- **Citation Grounding Ratio**: {rca.grounding_ratio:.0%}" if rca else "",
        "",
        "## Evidence Collected",
    ]
    for ev in incident.evidence:
        lines.append(f"- `{ev.evidence_id}` ({ev.kind}): {ev.summary}")

    lines.extend(["", "## Remediation & Policy Gate Decisions"])
    for ex in incident.executions:
        lines.append(
            f"- `{ex.action}` on `{ex.namespace}/{ex.target_service}` -> **{ex.verdict.value}** (`{ex.status}`)"
        )

    lines.extend(
        [
            "",
            "## Follow-Up Action Items (Owner / Target)",
            f"- [ ] Confirm permanent fix & alert tuning (`{blast.owner if blast else 'platform'}`)",
            "- [ ] Add regression test covering failure signature in `evals/suite.py`",
            "- [ ] Update corresponding runbook if mitigation steps evolved",
        ]
    )
    return "\n".join(line for line in lines if line is not None)
