# Database Connection Pool Exhaustion Runbook

## Symptoms
- `SQLSTATE 53300: remaining connection slots are reserved` or PgBouncer `cl_waiting` queue spike.
- Cascading timeouts across upstream checkout and payment services.

## Immediate Triage
1. Inspect `pg_stat_activity` for idle-in-transaction sessions or unindexed lock-holding queries.
2. Verify recent HPA scale-up did not multiply app pool size beyond PgBouncer `max_client_conn`.
3. Assess customer-facing blast radius on tier-0 payment/order paths.

## Policy-Gated Remediation
- **High-risk (human approval required):** `flush_connection_pool` with graceful drain.
- **Always permitted:** `page_oncall` to engage `data-platform` and service owner.

## Verification
- `pgbouncer_pools_cl_waiting` returns to 0 and p99 query wait time drops below 50ms.
