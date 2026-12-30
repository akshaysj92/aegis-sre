"""Service dependency topology DAG and blast-radius calculator."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegis.models import BlastRadiusReport, Severity
from aegis.yaml_loader import load_data_file

_TIER_WEIGHT = {
    "tier-0": 26.0,
    "tier-1": 16.0,
    "tier-2": 8.0,
}

_SEVERITY_MULTIPLIER = {
    Severity.CRITICAL: 1.35,
    Severity.HIGH: 1.15,
    Severity.MEDIUM: 0.90,
    Severity.LOW: 0.65,
    Severity.INFO: 0.40,
}


@dataclass(frozen=True)
class ServiceNode:
    name: str
    namespace: str = "default"
    tier: str = "tier-2"
    owner: str = "platform"
    slo_availability: float = 99.5
    customer_facing: bool = False
    dependencies: list[str] = field(default_factory=list)


class ServiceTopology:
    """Directed service dependency graph supporting reverse impact traversal."""

    def __init__(self, cluster: str, nodes: dict[str, ServiceNode]) -> None:
        self.cluster = cluster
        self.nodes = nodes
        self._reverse_edges: dict[str, list[str]] = {name: [] for name in nodes}
        for name, node in nodes.items():
            for dep in node.dependencies:
                self._reverse_edges.setdefault(dep, []).append(name)

    @classmethod
    def from_file(cls, path: Path | str) -> ServiceTopology:
        data = load_data_file(path)
        cluster = str(data.get("cluster", "default-cluster"))
        nodes: dict[str, ServiceNode] = {}
        for item in data.get("services", []):
            node = ServiceNode(
                name=str(item["name"]),
                namespace=str(item.get("namespace", "default")),
                tier=str(item.get("tier", "tier-2")),
                owner=str(item.get("owner", "platform")),
                slo_availability=float(item.get("slo_availability", 99.5)),
                customer_facing=bool(item.get("customer_facing", False)),
                dependencies=[str(d) for d in item.get("dependencies", [])],
            )
            nodes[node.name] = node
        return cls(cluster=cluster, nodes=nodes)

    def get_node(self, service: str, default_namespace: str = "default") -> ServiceNode:
        return self.nodes.get(
            service,
            ServiceNode(name=service, namespace=default_namespace, tier="tier-2"),
        )

    def upstream_dependents(self, service: str) -> list[str]:
        """Return all transitive callers impacted when `service` degrades."""
        visited: set[str] = set()
        queue: deque[str] = deque(self._reverse_edges.get(service, []))
        while queue:
            current = queue.popleft()
            if current in visited or current == service:
                continue
            visited.add(current)
            for parent in self._reverse_edges.get(current, []):
                if parent not in visited:
                    queue.append(parent)
        return sorted(visited)

    def compute_blast_radius(
        self,
        service: str,
        severity: Severity,
        error_rate: float | None = None,
        default_namespace: str = "default",
    ) -> BlastRadiusReport:
        node = self.get_node(service, default_namespace=default_namespace)
        upstream = self.upstream_dependents(service)
        downstream = list(node.dependencies)

        score = _TIER_WEIGHT.get(node.tier, 10.0)
        if node.customer_facing:
            score += 12.0

        for caller in upstream:
            caller_node = self.nodes.get(caller)
            if caller_node is None:
                score += 4.0
            elif caller_node.tier == "tier-0":
                score += 10.0
            elif caller_node.tier == "tier-1":
                score += 6.0
            else:
                score += 3.0

        score *= _SEVERITY_MULTIPLIER.get(severity, 1.0)
        bounded_score = round(min(100.0, max(1.0, score)), 1)

        # Monthly error budget fraction allowed = 1 - SLO/100 (e.g., 99.9% => 0.001)
        allowed_error = max(1.0 - (node.slo_availability / 100.0), 0.0001)
        observed_error = error_rate if error_rate is not None else 0.02
        # Express estimated burn rate relative to SLO error budget (1.0x = normal depletion)
        burn_rate = round(observed_error / allowed_error, 2)

        return BlastRadiusReport(
            root_service=node.name,
            namespace=node.namespace,
            tier=node.tier,
            customer_facing=node.customer_facing,
            upstream_impacted=upstream,
            downstream_dependencies=downstream,
            impacted_services_count=1 + len(upstream),
            blast_radius_score=bounded_score,
            estimated_error_budget_burn=burn_rate,
            owner=node.owner,
        )

    def to_graph_dict(self) -> dict[str, Any]:
        """Serialize nodes and directed edges for the SRE command center topology SVG."""
        nodes = [
            {
                "id": n.name,
                "namespace": n.namespace,
                "tier": n.tier,
                "owner": n.owner,
                "slo": n.slo_availability,
                "customer_facing": n.customer_facing,
            }
            for n in self.nodes.values()
        ]
        edges = [
            {"source": n.name, "target": dep} for n in self.nodes.values() for dep in n.dependencies
        ]
        return {"cluster": self.cluster, "nodes": nodes, "edges": edges}
