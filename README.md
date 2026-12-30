# AegisSRE — Autonomous Incident Triage, Blast-Radius Analysis & Policy-Gated Remediation Engine

[![CI](https://github.com/akshaysj92/aegis-sre/actions/workflows/ci.yml/badge.svg)](https://github.com/akshaysj92/aegis-sre/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> **Probabilistic AI inside deterministic SRE guardrails.**  
> AegisSRE ingests multi-source cloud-native telemetry, collapses alert storms, computes blast radius and SLO error-budget burn across your service dependency DAG, runs a bounded ReAct investigation grounded in curated runbooks (hybrid BM25 + TF-IDF RAG), and passes every AI-proposed remediation through a **Policy-as-Code gate** before generating reviewable **GitOps patches** and recording a **SHA-256 hash-chained audit trail**.

---

## Why This Architecture Matters

Most "AI DevOps" demos wire an LLM straight to `kubectl` or summarize a raw log paste. In production, that creates three unacceptable risks: **hallucinated root causes**, **unbounded destructive mutations**, and **zero regression safety** when prompts or models change.

AegisSRE is designed around production platform-engineering principles:

| Engineering Pillar | Implementation |
| --- | --- |
| **Alert Storm Suppression** | Fingerprint-based correlation (`namespace\|service\|incident_group`) collapses cascading symptom bursts (e.g., 8 alerts -> 1 incident, 87.5% noise reduction). |
| **Dependency DAG & Blast Radius** | Reverse topological traversal calculates transitive upstream callers, tier risk (`tier-0`/`tier-1`/`tier-2`), and estimated SLO error-budget burn rate before AI synthesis. |
| **Grounded AI Investigation** | Bounded ReAct tool loop collects numbered evidence IDs; post-synthesis verifier **strips hallucinated citations** and penalizes confidence when an LLM fabricates evidence. |
| **Pluggable Providers + Zero-Key Mode** | Clean `LLMProvider` protocol supporting **OpenAI**, **Gemini**, **Anthropic**, **Ollama**, and a deterministic **`HeuristicProvider`** fallback so CI, local demos, and outage fallbacks work with zero API keys. |
| **Policy-as-Code Guardrails** | Declarative [`config/policies.yaml`](config/policies.yaml) (mirrored in OPA/Rego at [`policies/remediation.rego`](policies/remediation.rego)) enforcing allowlists, protected namespaces (`kube-system`), blast-radius caps, tier-0 approvals, hourly cooldowns, confidence floors, and UTC change freezes. |
| **GitOps-First, Least-Privilege RBAC** | Helm `ClusterRole` is **read-only**. Mitigations emit unified diffs for ArgoCD/Kustomize review rather than handing `cluster-admin` to an LLM. |
| **Tamper-Evident Audit Ledger** | Append-only SHA-256 hash-chained SQLite ledger (verifiable via `aegis verify-audit` or `/api/v1/audit`), paired with a KMS + S3 Object Lock (WORM) Terraform foundation. |
| **AI Reliability Eval Gate** | Automated benchmark suite ([`src/aegis/evals/runner.py`](src/aegis/evals/runner.py)) runs on every PR as a hard CI gate covering RCA accuracy, citation grounding, policy compliance, dedup ratio, and p95 triage latency. |
| **Self-Observability** | Prometheus `/metrics` endpoint, structured JSON logs with per-incident correlation IDs, pre-provisioned Grafana dashboard, and Helm `ServiceMonitor`. |

---

## Architecture

```mermaid
flowchart LR
    A["Alertmanager / K8s / OTel / ArgoCD"] --> B["Signal Normalizer & Fingerprint Dedup"]
    B --> C["Bounded ReAct Investigator"]
    C --> D["Service Dependency DAG & Blast Radius"]
    C --> E["Hybrid BM25 + TF-IDF Runbook RAG"]
    C --> F["LLM Provider (OpenAI / Gemini / Anthropic / Ollama / Heuristic)"]
    F --> G["Citation Grounding Verifier"]
    G --> H["Deterministic Policy-as-Code Gate (YAML / Rego)"]
    H -->|ALLOW_AUTO| I["Dry-Run Executor / GitOps Diff"]
    H -->|REQUIRE_APPROVAL| J["Human-in-the-Loop Approval Queue"]
    H -->|DENY| K["Escalation Only (Protected NS / Destructive)"]
    I --> L["SHA-256 Hash-Chained Audit Ledger"]
    J --> L
    K --> L
    L --> M["Prometheus /metrics + Grafana + SRE Web UI"]
```

Deep dive and trade-off decisions:
- [`docs/architecture.md`](docs/architecture.md)
- [`docs/adr/0001-policy-gated-remediation.md`](docs/adr/0001-policy-gated-remediation.md)
- [`docs/adr/0002-deterministic-fallback-and-evals.md`](docs/adr/0002-deterministic-fallback-and-evals.md)
- [`docs/adr/0003-hash-chained-audit-log.md`](docs/adr/0003-hash-chained-audit-log.md)

---

## Quickstart (Zero API Keys Required)

### 1. Local Development & Live Dashboard

```bash
git clone https://github.com/akshaysj92/aegis-sre.git
cd aegis-sre
make install

# Run all checks & AI reliability evaluation gate
make lint
make typecheck
make test
make eval

# Run end-to-end simulation of 6 production failure scenarios in terminal
make demo

# Launch control plane + interactive dark-mode SRE dashboard on http://localhost:8080
make run
```

Open `http://localhost:8080` to:
- Trigger realistic incidents (`bad_canary_rollout`, `oomkill_memory_leak`, `db_connection_pool_exhaustion`, `coredns_latency_spike`, `tls_certificate_expiry`, `alert_storm_noise`)
- Inspect the live **Service Dependency Blast-Radius SVG Graph**
- Review bounded ReAct tool steps, cited evidence, and alternative hypotheses
- Approve/reject gated **GitOps unified diff patches**
- Read auto-drafted blameless **Postmortem Markdown**
- Inspect and verify the live **SHA-256 Hash-Chained Audit Ledger**
- Run the **AI Reliability Evaluation Scorecard** directly from the UI

### 2. Full Observability Stack (Docker Compose)

```bash
docker compose up --build
```

- **AegisSRE Control Plane & UI**: `http://localhost:8080`
- **Prometheus**: `http://localhost:9090` (pre-configured scraping `/metrics`)
- **Grafana**: `http://localhost:3000` (auto-provisioned *AegisSRE Overview* dashboard)

### 3. Enable a Live LLM Provider (Optional)

Copy `.env.example` to `.env` and select a provider (`openai`, `gemini`, `anthropic`, or `ollama`). If the remote provider times out or returns invalid JSON, AegisSRE automatically falls back to `HeuristicProvider` so incident triage never crashes.

```bash
export AEGIS_LLM_PROVIDER=gemini
export GEMINI_API_KEY="your-key"
export AEGIS_LLM_MODEL="gemini-2.5-flash"
```

---

## Latest Evaluation Benchmark Results

Measured via `python3 -m aegis.evals.runner` (`provider=heuristic`):

| Metric | Score |
| --- | ---: |
| RCA Top-1 Accuracy | **100%** (6/6) |
| Evidence Grounding Rate | **100%** |
| Policy Guardrail Compliance | **100%** |
| Audit Chain Integrity | **100%** |
| Triage p95 Latency | **0.92 ms** |

| Scenario | Service (`namespace`) | Blast Radius | Dedup | Policy Verdicts | Result |
| --- | --- | ---: | ---: | --- | :---: |
| `bad_canary_rollout` | `order-service` (`commerce`) | 55.2 | 0 | `REQUIRE_APPROVAL`, `REQUIRE_APPROVAL` | PASS |
| `oomkill_memory_leak` | `inventory-service` (`commerce`) | 39.1 | 0 | `ALLOW_AUTO`, `ALLOW_AUTO` | PASS |
| `db_connection_pool_exhaustion` | `payment-service` (`payments`) | 86.4 | 0 | `REQUIRE_APPROVAL`, `ALLOW_AUTO` | PASS |
| `coredns_latency_spike` | `coredns` (`kube-system`) | 100.0 | 0 | `DENY`, `ALLOW_AUTO` | PASS |
| `tls_certificate_expiry` | `edge-gateway` (`ingress`) | 43.7 | 0 | `REQUIRE_APPROVAL`, `ALLOW_AUTO` | PASS |
| `alert_storm_noise` | `notification-worker` (`messaging`) | 7.2 | 7 / 8 | `ALLOW_AUTO` | PASS |

---

## Kubernetes, GitOps & Infrastructure as Code

- **Hardened Container** ([`Dockerfile`](Dockerfile)): Multi-stage `python:3.12-slim`, non-root UID/GID `10001`, read-only rootfs ready, dropped Linux capabilities, built-in HTTP healthcheck.
- **Helm Chart** ([`deploy/helm/aegis-sre/`](deploy/helm/aegis-sre/)): `Deployment`, `Service`, `ServiceAccount` (IRSA-ready), read-only `ClusterRole`/`ClusterRoleBinding`, `ConfigMap`, `NetworkPolicy`, `PodDisruptionBudget`, `HPA`, and Prometheus Operator `ServiceMonitor`.
- **ArgoCD GitOps** ([`deploy/argocd/application.yaml`](deploy/argocd/application.yaml)): Automated self-healing sync targeting `deploy/helm/aegis-sre`.
- **Terraform (AWS EKS Foundation)** ([`deploy/terraform/`](deploy/terraform/)): KMS CMK with rotation, S3 Object Lock (WORM) audit archive bucket, encrypted SNS escalation topic, and least-privilege IRSA role.
- **OPA/Rego Reference Policy** ([`policies/remediation.rego`](policies/remediation.rego)): Mirrors the runtime YAML guardrails for Gatekeeper/sidecar deployments.
- **CI/CD** ([`.github/workflows/`](.github/workflows/)): PR quality checks (`ruff`, `mypy`, `pytest`), **AI evaluation regression gate**, container build check, Helm lint/template validation, and SemVer GHCR release workflow with SBOM & provenance attestation.

---

## REST API Surface

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/` | Interactive SRE Command Center dashboard |
| `GET` | `/healthz` / `/readyz` | Liveness and readiness probes (checks index + audit integrity) |
| `GET` | `/metrics` | Prometheus exposition metrics |
| `POST` | `/api/v1/alerts/ingest` | Ingest normalized `AlertSignal` JSON |
| `POST` | `/api/v1/webhooks/alertmanager` | Direct Prometheus Alertmanager webhook receiver |
| `GET` | `/api/v1/incidents` | List correlated incidents |
| `POST` | `/api/v1/incidents/{id}/executions/{exec_id}/approve` | Human-in-the-loop approval (blocks overriding `DENY`) |
| `POST` | `/api/v1/incidents/{id}/executions/{exec_id}/reject` | Reject action and escalate incident |
| `GET` | `/api/v1/audit` | Retrieve ledger entries & live SHA-256 chain verification |
| `GET` | `/api/v1/topology` | Service dependency graph nodes & edges |
| `POST` | `/api/v1/scenarios/{scenario_id}/trigger` | Fire built-in simulation scenario |
| `GET` | `/api/v1/evals/run` | Execute evaluation benchmark and return scorecard JSON |

---

## License

Released under the [MIT License](LICENSE).
