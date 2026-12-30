"""Abstract interface for pluggable AI investigation providers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from aegis.config import Settings
from aegis.models import (
    AlertSignal,
    BlastRadiusReport,
    EvidenceItem,
    ProposedAction,
    TokenUsage,
)


@dataclass
class InvestigationDraft:
    root_cause_category: str
    summary: str
    confidence: float
    cited_evidence_ids: list[str] = field(default_factory=list)
    alternative_hypotheses: list[str] = field(default_factory=list)
    proposed_actions: list[ProposedAction] = field(default_factory=list)
    token_usage: TokenUsage = field(default_factory=TokenUsage)


class LLMProvider(Protocol):
    """Protocol implemented by deterministic fallback and live LLM adapters."""

    name: str

    def synthesize(
        self,
        signal: AlertSignal,
        blast_radius: BlastRadiusReport,
        evidence: list[EvidenceItem],
        context: dict[str, Any],
    ) -> InvestigationDraft: ...


def build_provider(settings: Settings) -> LLMProvider:
    from aegis.llm.heuristic import HeuristicProvider
    from aegis.llm.providers import (
        AnthropicProvider,
        GeminiProvider,
        OllamaProvider,
        OpenAIProvider,
    )

    provider = settings.llm_provider.lower()
    if provider == "openai" and settings.openai_api_key:
        return OpenAIProvider(
            api_key=settings.openai_api_key,
            model=settings.llm_model or "gpt-4o-mini",
            timeout=settings.llm_timeout_seconds,
        )
    if provider == "gemini" and settings.gemini_api_key:
        return GeminiProvider(
            api_key=settings.gemini_api_key,
            model=settings.llm_model or "gemini-2.5-flash",
            timeout=settings.llm_timeout_seconds,
        )
    if provider == "anthropic" and settings.anthropic_api_key:
        return AnthropicProvider(
            api_key=settings.anthropic_api_key,
            model=settings.llm_model or "claude-3-5-sonnet-latest",
            timeout=settings.llm_timeout_seconds,
        )
    if provider == "ollama":
        return OllamaProvider(
            base_url=settings.ollama_base_url,
            model=settings.llm_model or "llama3.1:8b",
            timeout=settings.llm_timeout_seconds,
        )
    return HeuristicProvider()
