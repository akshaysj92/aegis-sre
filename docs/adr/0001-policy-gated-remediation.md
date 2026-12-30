# ADR-0001: Policy-Gated Remediation Over Direct LLM Execution

- **Status**: Accepted
- **Date**: 2026-12-29

## Context
Teams adopting AI for incident response often attempt to wire LLM tool-calling directly to Kubernetes APIs (`kubectl delete`, `kubectl patch`, `helm rollback`). During multi-service outages, an unguarded hallucination or misclassified root cause can amplify blast radius and violate compliance controls.

## Decision
1. LLM output is treated strictly as an **untrusted proposal**.
2. A deterministic `PolicyEngine` (mirrored in OPA/Rego at `policies/remediation.rego`) evaluates every action across risk tier, namespace protection, blast radius, cooldown limits, confidence floor, and change-freeze windows.
3. Mutating Kubernetes RBAC is withheld from the control plane; the Helm `ClusterRole` is **read-only**, and remediation outputs are emitted as reviewable GitOps unified diffs.

## Consequences
- Zero risk of destructive cluster mutations triggered by prompt injection or LLM hallucination.
- Clear SOC2/ISO-27001 audit boundary between recommendation and execution.
- Slight latency overhead when human approval is required for tier-0 / high-risk actions (intentional safety trade-off).
