# ADR-0002: Deterministic Fallback Provider and CI Evaluation Gates

- **Status**: Accepted
- **Date**: 2026-12-29

## Context
AI operations platforms fail in two common ways:
1. During an outage or CI test run, external LLM API keys may be unavailable, rate-limited, or experiencing degraded latency.
2. Prompt/model edits silently regress triage accuracy or safety compliance.

## Decision
- Maintain a zero-key deterministic `HeuristicProvider` implementing the same `LLMProvider` protocol as OpenAI, Gemini, Anthropic, and Ollama.
- Automatically fall back to `HeuristicProvider` if a live provider times out or emits invalid JSON.
- Run an automated benchmark suite (`aegis.evals.runner`) in GitHub Actions enforcing 100% policy guardrail compliance, 100% citation grounding, and 100% top-1 RCA accuracy across canonical scenarios before merging.

## Consequences
- Anyone can run `make demo`, `make eval`, and the full dashboard with zero secrets.
- Incident triage remains available even when third-party AI APIs are down.
