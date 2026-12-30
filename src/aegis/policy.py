"""Deterministic Policy-as-Code guardrail engine governing AI remediation proposals."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.models import (
    BlastRadiusReport,
    PolicyEvaluation,
    PolicyVerdict,
    ProposedAction,
    RiskLevel,
)
from aegis.yaml_loader import load_data_file


@dataclass(frozen=True)
class ActionPolicy:
    risk_level: RiskLevel = RiskLevel.HIGH
    auto_approve: bool = False
    requires_approval_on_tier0: bool = True
    denied: bool = False
    max_replica_delta: int | None = None
    description: str = ""


@dataclass(frozen=True)
class PolicyConfig:
    dry_run_default: bool = True
    max_auto_blast_radius: float = 45.0
    max_actions_per_service_per_hour: int = 2
    protected_namespaces: frozenset[str] = field(
        default_factory=lambda: frozenset({"kube-system", "kube-public", "security"})
    )
    change_freeze_utc_hours: frozenset[int] = field(default_factory=frozenset)
    actions: dict[str, ActionPolicy] = field(default_factory=dict)


class PolicyEngine:
    """Evaluates every AI-proposed action against deterministic safety guardrails."""

    def __init__(self, config: PolicyConfig) -> None:
        self.config = config

    @classmethod
    def from_file(cls, path: Path | str) -> PolicyEngine:
        raw = load_data_file(path)
        global_cfg = raw.get("global", {}) or {}
        actions_map: dict[str, ActionPolicy] = {}
        for name, cfg in (raw.get("actions", {}) or {}).items():
            actions_map[str(name)] = _parse_action_policy(cfg or {})
        policy_cfg = PolicyConfig(
            dry_run_default=bool(global_cfg.get("dry_run_default", True)),
            max_auto_blast_radius=float(global_cfg.get("max_auto_blast_radius", 45.0)),
            max_actions_per_service_per_hour=int(
                global_cfg.get("max_actions_per_service_per_hour", 2)
            ),
            protected_namespaces=frozenset(
                str(ns) for ns in global_cfg.get("protected_namespaces", [])
            ),
            change_freeze_utc_hours=frozenset(
                int(h) for h in global_cfg.get("change_freeze_utc_hours", [])
            ),
            actions=actions_map,
        )
        return cls(policy_cfg)

    def evaluate(
        self,
        proposal: ProposedAction,
        blast_radius: BlastRadiusReport,
        confidence: float,
        recent_actions_1h: int = 0,
        dry_run: bool | None = None,
        now_utc: datetime | None = None,
    ) -> PolicyEvaluation:
        effective_dry_run = self.config.dry_run_default if dry_run is None else dry_run
        now = now_utc or datetime.now(UTC)
        policy = self.config.actions.get(proposal.action)
        guardrails = [
            "allowlist_check",
            "destructive_action_block",
            "protected_namespace_check",
            "rate_limit_cooldown",
            "blast_radius_threshold",
            "tier0_approval_guard",
            "confidence_floor",
            "change_freeze_window",
        ]

        if policy is None:
            return PolicyEvaluation(
                action=proposal.action,
                risk_level=RiskLevel.CRITICAL,
                verdict=PolicyVerdict.DENY,
                reasons=[f"Action '{proposal.action}' is not declared in policy allowlist."],
                guardrails_checked=guardrails,
                dry_run=effective_dry_run,
            )

        if policy.denied:
            return PolicyEvaluation(
                action=proposal.action,
                risk_level=policy.risk_level,
                verdict=PolicyVerdict.DENY,
                reasons=[f"Action '{proposal.action}' is unconditionally prohibited by policy."],
                guardrails_checked=guardrails,
                dry_run=effective_dry_run,
            )

        # Safe communication/grouping actions are always permitted even in protected namespaces
        is_non_mutating = proposal.action in {"page_oncall", "suppress_alert_storm"}

        if not is_non_mutating and proposal.namespace in self.config.protected_namespaces:
            return PolicyEvaluation(
                action=proposal.action,
                risk_level=policy.risk_level,
                verdict=PolicyVerdict.DENY,
                reasons=[
                    f"Mutating action '{proposal.action}' is denied in protected namespace '{proposal.namespace}'."
                ],
                guardrails_checked=guardrails,
                dry_run=effective_dry_run,
            )

        approval_reasons: list[str] = []

        if not policy.auto_approve:
            approval_reasons.append(
                f"Policy requires human-in-the-loop approval for '{proposal.action}'."
            )

        if not is_non_mutating:
            if policy.requires_approval_on_tier0 and blast_radius.tier == "tier-0":
                approval_reasons.append(
                    f"Target '{proposal.target_service}' is tier-0; human approval required."
                )

            if blast_radius.blast_radius_score > self.config.max_auto_blast_radius:
                approval_reasons.append(
                    f"Blast radius score {blast_radius.blast_radius_score} exceeds auto threshold "
                    f"{self.config.max_auto_blast_radius}."
                )

            if recent_actions_1h >= self.config.max_actions_per_service_per_hour:
                approval_reasons.append(
                    f"Cooldown active: {recent_actions_1h} actions executed on "
                    f"'{proposal.target_service}' in the last hour."
                )

            if now.hour in self.config.change_freeze_utc_hours:
                approval_reasons.append(f"Active UTC change freeze window (hour={now.hour:02d}).")

            min_confidence = 0.70 if policy.risk_level == RiskLevel.LOW else 0.75
            if confidence < min_confidence:
                approval_reasons.append(
                    f"AI confidence {confidence:.2f} is below required floor {min_confidence:.2f}."
                )

            if policy.max_replica_delta is not None:
                delta = int(proposal.parameters.get("replica_delta", 0))
                if delta > policy.max_replica_delta:
                    approval_reasons.append(
                        f"Requested replica delta +{delta} exceeds max auto delta +{policy.max_replica_delta}."
                    )

        if approval_reasons:
            return PolicyEvaluation(
                action=proposal.action,
                risk_level=policy.risk_level,
                verdict=PolicyVerdict.REQUIRE_APPROVAL,
                reasons=approval_reasons,
                guardrails_checked=guardrails,
                dry_run=effective_dry_run,
            )

        return PolicyEvaluation(
            action=proposal.action,
            risk_level=policy.risk_level,
            verdict=PolicyVerdict.ALLOW_AUTO,
            reasons=["All deterministic policy guardrails passed."],
            guardrails_checked=guardrails,
            dry_run=effective_dry_run,
        )


def _parse_action_policy(cfg: dict[str, Any]) -> ActionPolicy:
    risk_raw = str(cfg.get("risk_level", "high")).lower()
    risk = RiskLevel(risk_raw) if risk_raw in {r.value for r in RiskLevel} else RiskLevel.HIGH
    max_delta = cfg.get("max_replica_delta")
    return ActionPolicy(
        risk_level=risk,
        auto_approve=bool(cfg.get("auto_approve", False)),
        requires_approval_on_tier0=bool(cfg.get("requires_approval_on_tier0", True)),
        denied=bool(cfg.get("denied", False)),
        max_replica_delta=int(max_delta) if max_delta is not None else None,
        description=str(cfg.get("description", "")),
    )
