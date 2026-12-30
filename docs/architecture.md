# AegisSRE Architecture Deep Dive

## Design Philosophy: Probabilistic AI Inside Deterministic Guardrails

Large Language Models excel at correlating messy telemetry, summarizing diffs, and synthesizing runbooks—but they are **non-deterministic** and prone to hallucination under pressure. In production Kubernetes environments, handing raw `kubectl` write access to an LLM is an unacceptable operational risk.

AegisSRE enforces a strict separation of concerns:

1. **Deterministic Ingestion & Correlation**: Alertmanager, Kubernetes, OpenTelemetry, and ArgoCD signals are normalized into typed Pydantic models and collapsed via SHA-256 fingerprints (`namespace|service|incident_group`) to stop alert storms.
2. **Deterministic Blast-Radius DAG**: Reverse topological traversal computes transitive upstream callers, service tier impact (`tier-0`/`tier-1`/`tier-2`), and estimated SLO error-budget burn rate before AI reasoning begins.
3. **Grounded, Bounded AI Investigation**: A bounded ReAct tool loop gathers numbered evidence (`ev-signal-1`, `ev-topology-1`, `ev-logs-1`, `ev-deploy-1`, `ev-runbook-*`). Any citation returned by the model that does not exist verbatim in the evidence set is **automatically stripped** and penalizes the reported confidence score.
4. **Deterministic Policy-as-Code Gate**: Every proposed remediation action passes through `PolicyEngine` (mirrored in `policies/remediation.rego` for OPA/Gatekeeper teams). It checks allowlists, destructive action bans, protected namespaces (`kube-system`, `kube-public`, `security`), blast-radius caps, tier-0 rules, hourly per-service cooldowns, confidence floors, and UTC change-freeze windows.
5. **GitOps-First Remediation & Auditability**: Instead of mutating live clusters with `cluster-admin`, AegisSRE emits reviewable unified-diff patches for ArgoCD/Kustomize and records every event in an append-only **SHA-256 hash-chained audit ledger**.

## Failure Modes & Mitigations

| Failure Mode | Mitigation |
| --- | --- |
| Live LLM outage / timeout during incident | Automatic fallback to zero-key `HeuristicProvider` |
| Hallucinated evidence or log lines | Post-synthesis citation verifier strips fabricated IDs & lowers confidence |
| Alert storm exhausting LLM budget | Fingerprint deduplication window collapses derivative symptoms before triage |
| Runaway auto-remediation loop | Per-service hourly cooldown + blast-radius threshold + default `dry_run=true` |
| Tampered incident audit trail | SHA-256 hash chain (`verify-audit`) + S3 Object Lock Terraform module |

## Production Rollout Phases

- **Phase 1 — Shadow / Read-Only**: Deploy Helm chart with `AEGIS_DRY_RUN=true`. Measure RCA accuracy & alert noise reduction.
- **Phase 2 — Human-in-the-Loop GitOps**: Enable webhook ingestion and require SRE approval for generated revert PRs.
- **Phase 3 — Narrow Autonomy**: Allow low-risk `freeze_canary` / `suppress_alert_storm` below blast-radius cap while keeping tier-0 and protected namespaces gated.
