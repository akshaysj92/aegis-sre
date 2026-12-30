"""Zero-dependency thread-safe Prometheus exposition-format metrics registry."""

from __future__ import annotations

import threading
from collections import defaultdict


class MetricsRegistry:
    """Tracks operational, guardrail, and AI cost telemetry for Prometheus scraping."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = defaultdict(float)
        self._help: dict[str, str] = {}
        self._types: dict[str, str] = {}
        self._hist_sum: dict[str, float] = defaultdict(float)
        self._hist_count: dict[str, int] = defaultdict(int)
        self._hist_buckets: dict[str, dict[float, int]] = defaultdict(lambda: defaultdict(int))
        self._bucket_bounds: tuple[float, ...] = (
            0.005,
            0.01,
            0.025,
            0.05,
            0.1,
            0.25,
            0.5,
            1.0,
            2.5,
            5.0,
            10.0,
        )

        self._register(
            "aegis_signals_ingested_total", "counter", "Total normalized alert signals ingested."
        )
        self._register(
            "aegis_signals_deduplicated_total",
            "counter",
            "Alert signals suppressed by fingerprint deduplication.",
        )
        self._register(
            "aegis_incidents_triaged_total",
            "counter",
            "Total incidents triaged by severity and category.",
        )
        self._register(
            "aegis_policy_decisions_total",
            "counter",
            "Policy-as-Code verdicts emitted for proposed actions.",
        )
        self._register(
            "aegis_remediation_actions_total",
            "counter",
            "Remediation actions by action type and status.",
        )
        self._register(
            "aegis_llm_tokens_total", "counter", "Total LLM tokens consumed by provider and kind."
        )
        self._register(
            "aegis_llm_cost_usd_total", "counter", "Estimated cumulative LLM inference cost in USD."
        )
        self._register(
            "aegis_triage_duration_seconds",
            "histogram",
            "End-to-end incident triage latency in seconds.",
        )

    def _register(self, name: str, metric_type: str, help_text: str) -> None:
        self._types[name] = metric_type
        self._help[name] = help_text

    def inc(self, name: str, amount: float = 1.0, **labels: str) -> None:
        label_key = tuple(sorted(labels.items()))
        with self._lock:
            self._counters[(name, label_key)] += amount

    def observe(self, name: str, value: float) -> None:
        with self._lock:
            self._hist_sum[name] += value
            self._hist_count[name] += 1
            for bound in self._bucket_bounds:
                if value <= bound:
                    self._hist_buckets[name][bound] += 1

    def render_prometheus(self) -> str:
        lines: list[str] = []
        with self._lock:
            for name, mtype in self._types.items():
                lines.append(f"# HELP {name} {self._help[name]}")
                lines.append(f"# TYPE {name} {mtype}")
                if mtype == "counter":
                    matched = [
                        (labels, val)
                        for (mname, labels), val in self._counters.items()
                        if mname == name
                    ]
                    if not matched:
                        lines.append(f"{name} 0")
                    else:
                        for labels, val in sorted(matched):
                            if labels:
                                lbl_str = ",".join(f'{k}="{_escape(v)}"' for k, v in labels)
                                lines.append(f"{name}{{{lbl_str}}} {val:.6g}")
                            else:
                                lines.append(f"{name} {val:.6g}")
                elif mtype == "histogram":
                    buckets = self._hist_buckets[name]
                    for bound in self._bucket_bounds:
                        lines.append(f'{name}_bucket{{le="{bound}"}} {buckets.get(bound, 0)}')
                    lines.append(f'{name}_bucket{{le="+Inf"}} {self._hist_count[name]}')
                    lines.append(f"{name}_sum {self._hist_sum[name]:.6f}")
                    lines.append(f"{name}_count {self._hist_count[name]}")
        return "\n".join(lines) + "\n"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
