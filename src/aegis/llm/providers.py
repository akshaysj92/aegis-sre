"""Optional live LLM provider adapters (OpenAI, Gemini, Anthropic, Ollama).

Uses Python stdlib urllib so zero extra SDKs are needed in minimal images.
Every live call enforces a strict JSON output schema and falls back cleanly
to HeuristicProvider on transport or parse failures so incident triage never crashes.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Any

from aegis.llm.base import InvestigationDraft
from aegis.llm.heuristic import HeuristicProvider
from aegis.models import (
    AlertSignal,
    BlastRadiusReport,
    EvidenceItem,
    ProposedAction,
    TokenUsage,
)

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """You are AegisSRE, a staff-level Site Reliability Engineer AI.
Analyze the incident signal, blast radius, and numbered evidence items.
CRITICAL RULES:
1. Only cite evidence IDs that appear verbatim in the provided evidence list.
2. Never propose destructive commands (drop_database, delete_namespace, exec_shell).
3. Respond with strict JSON matching this schema:
{
  "root_cause_category": "string",
  "summary": "string",
  "confidence": 0.0-1.0,
  "cited_evidence_ids": ["ev-..."],
  "alternative_hypotheses": ["string"],
  "proposed_actions": [
    {
      "action": "freeze_canary|rollback_deployment|scale_replicas|restart_pod|flush_connection_pool|renew_certificate|suppress_alert_storm|page_oncall",
      "target_service": "string",
      "namespace": "string",
      "parameters": {},
      "rationale": "string",
      "expected_effect": "string"
    }
  ]
}
"""


def _build_user_prompt(
    signal: AlertSignal,
    blast_radius: BlastRadiusReport,
    evidence: list[EvidenceItem],
) -> str:
    payload = {
        "signal": signal.model_dump(mode="json"),
        "blast_radius": blast_radius.model_dump(mode="json"),
        "evidence": [e.model_dump(mode="json") for e in evidence],
    }
    return json.dumps(payload, indent=2)


def _post_json(
    url: str, body: dict[str, Any], headers: dict[str, str], timeout: float
) -> dict[str, Any]:
    req = urllib.request.Request(
        url=url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _parse_draft(
    raw_text: str,
    provider: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    cost_per_1k_in: float,
    cost_per_1k_out: float,
) -> InvestigationDraft:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.startswith("json"):
            cleaned = cleaned[4:].strip()
    data = json.loads(cleaned)
    actions = [ProposedAction.model_validate(a) for a in data.get("proposed_actions", [])]
    cost = round(
        (prompt_tokens / 1000.0) * cost_per_1k_in + (completion_tokens / 1000.0) * cost_per_1k_out,
        6,
    )
    return InvestigationDraft(
        root_cause_category=str(data.get("root_cause_category", "unknown_degradation")),
        summary=str(data.get("summary", "")),
        confidence=max(0.0, min(1.0, float(data.get("confidence", 0.5)))),
        cited_evidence_ids=[str(c) for c in data.get("cited_evidence_ids", [])],
        alternative_hypotheses=[str(h) for h in data.get("alternative_hypotheses", [])],
        proposed_actions=actions,
        token_usage=TokenUsage(
            provider=provider,
            model=model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            estimated_cost_usd=cost,
        ),
    )


class _SafeFallbackMixin:
    name: str
    _fallback: HeuristicProvider

    def _safe_run(
        self,
        fn: Any,
        signal: AlertSignal,
        blast_radius: BlastRadiusReport,
        evidence: list[EvidenceItem],
        context: dict[str, Any],
    ) -> InvestigationDraft:
        try:
            return fn()
        except Exception as exc:
            logger.warning(
                "Live LLM provider failed; falling back to heuristic engine",
                extra={"extra_fields": {"provider": self.name, "error": str(exc)}},
            )
            return self._fallback.synthesize(signal, blast_radius, evidence, context)


class OpenAIProvider(_SafeFallbackMixin):
    name = "openai"

    def __init__(self, api_key: str, model: str, timeout: float = 20.0) -> None:
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self._fallback = HeuristicProvider()

    def synthesize(
        self,
        signal: AlertSignal,
        blast_radius: BlastRadiusReport,
        evidence: list[EvidenceItem],
        context: dict[str, Any],
    ) -> InvestigationDraft:
        def _call() -> InvestigationDraft:
            resp = _post_json(
                "https://api.openai.com/v1/chat/completions",
                {
                    "model": self.model,
                    "temperature": 0.0,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": _SYSTEM_PROMPT},
                        {
                            "role": "user",
                            "content": _build_user_prompt(signal, blast_radius, evidence),
                        },
                    ],
                },
                {"Authorization": f"Bearer {self.api_key}"},
                self.timeout,
            )
            content = resp["choices"][0]["message"]["content"]
            usage = resp.get("usage", {})
            return _parse_draft(
                content,
                provider=self.name,
                model=self.model,
                prompt_tokens=int(usage.get("prompt_tokens", 0)),
                completion_tokens=int(usage.get("completion_tokens", 0)),
                cost_per_1k_in=0.00015,
                cost_per_1k_out=0.0006,
            )

        return self._safe_run(_call, signal, blast_radius, evidence, context)


class GeminiProvider(_SafeFallbackMixin):
    name = "gemini"

    def __init__(self, api_key: str, model: str, timeout: float = 20.0) -> None:
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self._fallback = HeuristicProvider()

    def synthesize(
        self,
        signal: AlertSignal,
        blast_radius: BlastRadiusReport,
        evidence: list[EvidenceItem],
        context: dict[str, Any],
    ) -> InvestigationDraft:
        def _call() -> InvestigationDraft:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
            resp = _post_json(
                url,
                {
                    "systemInstruction": {"parts": [{"text": _SYSTEM_PROMPT}]},
                    "contents": [
                        {"parts": [{"text": _build_user_prompt(signal, blast_radius, evidence)}]}
                    ],
                    "generationConfig": {
                        "temperature": 0.0,
                        "responseMimeType": "application/json",
                    },
                },
                {"x-goog-api-key": self.api_key},
                self.timeout,
            )
            content = resp["candidates"][0]["content"]["parts"][0]["text"]
            meta = resp.get("usageMetadata", {})
            return _parse_draft(
                content,
                provider=self.name,
                model=self.model,
                prompt_tokens=int(meta.get("promptTokenCount", 0)),
                completion_tokens=int(meta.get("candidatesTokenCount", 0)),
                cost_per_1k_in=0.0001,
                cost_per_1k_out=0.0004,
            )

        return self._safe_run(_call, signal, blast_radius, evidence, context)


class AnthropicProvider(_SafeFallbackMixin):
    name = "anthropic"

    def __init__(self, api_key: str, model: str, timeout: float = 20.0) -> None:
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self._fallback = HeuristicProvider()

    def synthesize(
        self,
        signal: AlertSignal,
        blast_radius: BlastRadiusReport,
        evidence: list[EvidenceItem],
        context: dict[str, Any],
    ) -> InvestigationDraft:
        def _call() -> InvestigationDraft:
            resp = _post_json(
                "https://api.anthropic.com/v1/messages",
                {
                    "model": self.model,
                    "max_tokens": 1024,
                    "temperature": 0.0,
                    "system": _SYSTEM_PROMPT,
                    "messages": [
                        {
                            "role": "user",
                            "content": _build_user_prompt(signal, blast_radius, evidence),
                        }
                    ],
                },
                {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"},
                self.timeout,
            )
            content = resp["content"][0]["text"]
            usage = resp.get("usage", {})
            return _parse_draft(
                content,
                provider=self.name,
                model=self.model,
                prompt_tokens=int(usage.get("input_tokens", 0)),
                completion_tokens=int(usage.get("output_tokens", 0)),
                cost_per_1k_in=0.003,
                cost_per_1k_out=0.015,
            )

        return self._safe_run(_call, signal, blast_radius, evidence, context)


class OllamaProvider(_SafeFallbackMixin):
    name = "ollama"

    def __init__(self, base_url: str, model: str, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self._fallback = HeuristicProvider()

    def synthesize(
        self,
        signal: AlertSignal,
        blast_radius: BlastRadiusReport,
        evidence: list[EvidenceItem],
        context: dict[str, Any],
    ) -> InvestigationDraft:
        def _call() -> InvestigationDraft:
            resp = _post_json(
                f"{self.base_url}/api/chat",
                {
                    "model": self.model,
                    "stream": False,
                    "format": "json",
                    "messages": [
                        {"role": "system", "content": _SYSTEM_PROMPT},
                        {
                            "role": "user",
                            "content": _build_user_prompt(signal, blast_radius, evidence),
                        },
                    ],
                },
                {},
                self.timeout,
            )
            content = resp["message"]["content"]
            return _parse_draft(
                content,
                provider=self.name,
                model=self.model,
                prompt_tokens=int(resp.get("prompt_eval_count", 0)),
                completion_tokens=int(resp.get("eval_count", 0)),
                cost_per_1k_in=0.0,
                cost_per_1k_out=0.0,
            )

        return self._safe_run(_call, signal, blast_radius, evidence, context)
