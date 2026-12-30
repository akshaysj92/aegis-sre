# CoreDNS Latency Spike Runbook

## Symptoms
- Elevated `coredns_dns_request_duration_seconds`, `SERVFAIL`, or `i/o timeout` across cluster.local lookups.
- Node conntrack drops on UDP port 53 or upstream VPC DNS throttling.

## Safety Policy
- CoreDNS runs in `kube-system`, a **protected namespace**.
- AegisSRE policy **DENIES** autonomous mutations in `kube-system` and requires human SRE execution.

## Investigation Steps
1. Check `nf_conntrack_count` vs `nf_conntrack_max` on affected worker nodes.
2. Confirm whether NodeLocal DNSCache is healthy and reducing `ndots:5` search fanout.
3. Verify CoreDNS pod CPU throttling and replica distribution across availability zones.

## Verification
- DNS lookup p99 returns below 15ms with zero `SERVFAIL` responses.
