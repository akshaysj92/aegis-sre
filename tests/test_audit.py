from aegis.audit import GENESIS_HASH, build_audit_entry, verify_audit_chain


def test_audit_chain_detects_tampering() -> None:
    e1 = build_audit_entry(1, "incident_triaged", "inc-1", "ai:heuristic", {"a": 1}, GENESIS_HASH)
    e2 = build_audit_entry(2, "remediation_approved", "inc-1", "oncall", {"b": 2}, e1.entry_hash)

    valid, broken, _ = verify_audit_chain([e1, e2])
    assert valid is True
    assert broken is None

    # Mutate payload after hashing
    tampered = e1.model_copy(update={"payload": {"a": 999}})
    valid2, broken2, msg = verify_audit_chain([tampered, e2])
    assert valid2 is False
    assert broken2 == 1
    assert "tampered" in msg.lower()
