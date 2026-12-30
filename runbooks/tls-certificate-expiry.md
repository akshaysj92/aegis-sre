# TLS Certificate Expiry Runbook

## Symptoms
- `certmanager_certificate_expiration_timestamp_seconds` below 24h warning or 6h critical threshold.
- `x509` expiry errors or TLS handshake failures at ingress / edge gateway.

## Immediate Triage
1. Inspect `kubectl describe certificate,order,challenge -n ingress`.
2. Check if WAF rules, DNS propagation, or NetworkPolicies block ACME HTTP-01/DNS-01 challenges.
3. Confirm whether edge pods reloaded the updated TLS secret.

## Policy-Gated Remediation
- **High-risk (human approval required):** `renew_certificate` via `cert-manager.io/force-renewal`.
- **Always permitted:** `page_oncall` to alert `platform-edge`.

## Verification
- `openssl s_client` confirms valid leaf cert chain with > 60 days remaining.
