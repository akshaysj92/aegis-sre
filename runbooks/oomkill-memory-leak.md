# OOMKilled Memory Leak Runbook

## Symptoms
- Pod terminations with `reason: OOMKilled` and exit code `137`.
- Monotonic container working-set memory growth approaching cgroup memory limits.

## Immediate Triage
1. Check `kubectl describe pod <pod> -n <ns>` for last terminated exit code 137 and restart count.
2. Inspect pprof/heap profiles or GC pause metrics before deleting the last affected pod.
3. Differentiate bursty traffic saturation from steady unbounded memory leak.

## Policy-Gated Remediation
- **Temporary relief:** `scale_replicas` (bounded delta <= 4 on non-tier-0) and graceful `restart_pod`.
- **Permanent fix:** Right-size requests/limits or patch leaking buffer/cache in code.

## Verification
- Container restarts stabilize at 0 over 30 minutes and RSS stays below 75% of limit.
