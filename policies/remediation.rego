# Reference OPA/Rego policy mirroring config/policies.yaml.
# Designed for teams integrating AegisSRE decisions with OPA Gatekeeper
# or an external policy sidecar in multi-cluster Kubernetes environments.
package aegis.remediation

default allow_auto := false
default require_approval := true
default deny := false

protected_namespaces := {"kube-system", "kube-public", "security"}

forbidden_actions := {"drop_database", "delete_namespace", "exec_shell"}

low_risk_auto_actions := {
    "freeze_canary",
    "restart_pod",
    "page_oncall",
    "suppress_alert_storm",
}

deny if {
    input.action in forbidden_actions
}

deny if {
    input.action != "page_oncall"
    input.namespace in protected_namespaces
    input.action != "suppress_alert_storm"
}

allow_auto if {
    not deny
    input.action in low_risk_auto_actions
    input.blast_radius_score <= 45
    input.recent_actions_1h < 2
    input.confidence >= 0.70
}

allow_auto if {
    not deny
    input.action == "scale_replicas"
    input.tier != "tier-0"
    input.blast_radius_score <= 45
    input.recent_actions_1h < 2
    input.confidence >= 0.75
    input.replica_delta <= 4
}

require_approval if {
    not deny
    not allow_auto
}

decision := {
    "verdict": verdict,
    "allow_auto": allow_auto,
    "require_approval": require_approval,
    "deny": deny,
} if {
    verdict := "DENY"
    deny
} else := {
    "verdict": "ALLOW_AUTO",
    "allow_auto": allow_auto,
    "require_approval": false,
    "deny": false,
} if {
    allow_auto
} else := {
    "verdict": "REQUIRE_APPROVAL",
    "allow_auto": false,
    "require_approval": true,
    "deny": false,
}
