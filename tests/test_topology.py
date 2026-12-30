from pathlib import Path

from aegis.models import Severity
from aegis.topology import ServiceTopology

TOPOLOGY_PATH = Path(__file__).resolve().parents[1] / "config" / "topology.yaml"


def test_coredns_has_cluster_wide_blast_radius() -> None:
    topo = ServiceTopology.from_file(TOPOLOGY_PATH)
    report = topo.compute_blast_radius("coredns", Severity.CRITICAL, error_rate=0.05)
    assert report.tier == "tier-0"
    assert "api-gateway" in report.upstream_impacted
    assert "edge-gateway" in report.upstream_impacted
    assert report.blast_radius_score > 70.0


def test_leaf_service_lower_blast_radius_than_tier0_db() -> None:
    topo = ServiceTopology.from_file(TOPOLOGY_PATH)
    leaf = topo.compute_blast_radius("notification-worker", Severity.MEDIUM, error_rate=0.01)
    db = topo.compute_blast_radius("postgres-payments", Severity.CRITICAL, error_rate=0.05)
    assert db.blast_radius_score > leaf.blast_radius_score
    assert "payment-service" in db.upstream_impacted
