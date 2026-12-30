"""Typed runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    return int(raw) if raw is not None and raw.strip() else default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    return float(raw) if raw is not None and raw.strip() else default


def _default_root() -> Path:
    return Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    env: str = field(default_factory=lambda: os.getenv("AEGIS_ENV", "development"))
    host: str = field(default_factory=lambda: os.getenv("AEGIS_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: _env_int("AEGIS_PORT", 8080))
    log_level: str = field(default_factory=lambda: os.getenv("AEGIS_LOG_LEVEL", "INFO"))
    log_format: str = field(default_factory=lambda: os.getenv("AEGIS_LOG_FORMAT", "json"))

    llm_provider: str = field(
        default_factory=lambda: os.getenv("AEGIS_LLM_PROVIDER", "heuristic").lower()
    )
    llm_model: str = field(default_factory=lambda: os.getenv("AEGIS_LLM_MODEL", ""))
    llm_timeout_seconds: float = field(
        default_factory=lambda: _env_float("AEGIS_LLM_TIMEOUT_SECONDS", 20.0)
    )
    llm_max_steps: int = field(default_factory=lambda: _env_int("AEGIS_LLM_MAX_STEPS", 6))
    llm_temperature: float = field(default_factory=lambda: _env_float("AEGIS_LLM_TEMPERATURE", 0.0))

    openai_api_key: str = field(default_factory=lambda: os.getenv("OPENAI_API_KEY", ""))
    gemini_api_key: str = field(default_factory=lambda: os.getenv("GEMINI_API_KEY", ""))
    anthropic_api_key: str = field(default_factory=lambda: os.getenv("ANTHROPIC_API_KEY", ""))
    ollama_base_url: str = field(
        default_factory=lambda: os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    )

    dry_run: bool = field(default_factory=lambda: _env_bool("AEGIS_DRY_RUN", True))
    dedup_window_seconds: int = field(
        default_factory=lambda: _env_int("AEGIS_DEDUP_WINDOW_SECONDS", 300)
    )

    policy_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("AEGIS_POLICY_PATH", str(_default_root() / "config" / "policies.yaml"))
        )
    )
    topology_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("AEGIS_TOPOLOGY_PATH", str(_default_root() / "config" / "topology.yaml"))
        )
    )
    runbooks_dir: Path = field(
        default_factory=lambda: Path(
            os.getenv("AEGIS_RUNBOOKS_DIR", str(_default_root() / "runbooks"))
        )
    )
    storage_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("AEGIS_STORAGE_PATH", str(_default_root() / "data" / "aegis.db"))
        )
    )
