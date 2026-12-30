# Bad Canary Rollout Runbook

## Symptoms
- Sudden HTTP 5xx (502/504) or p99 latency spike immediately following an ArgoCD / Argo Rollout revision bump.
- Errors concentrated on canary pod hashes before full promotion.

## Immediate Triage
1. Verify canary weight and revision delta using `kubectl argo rollouts get rollout <service> -n <ns>`.
2. Compare error rates between baseline and canary pod template hashes in Prometheus.
3. Freeze canary progression to cap customer impact before investigating application traces.

## Policy-Gated Remediation
- **Auto-allowed (when below blast-radius cap):** `freeze_canary`.
- **Approval required:** `rollback_deployment` via GitOps revert PR pinning the previous healthy image tag.

## Verification
- Error rate drops below 0.5% within 3 minutes of pause/revert.
- Zero regression across upstream API gateway SLO burn alerts.
