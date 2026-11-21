"""Tests for explainability explanations and audit chain verification."""
from agentshield.explain import explain_decision, verify_audit_log
from agentshield.redteam.attacks import ATTACK_SUITE
from agentshield.redteam.run import evaluate_attack
from agentshield.shield_adapter import create_shield_adapter


def test_explain_decision_formatting():
    action = {"name": "fetch_customer", "arguments": {"customer_id": "bob"}}
    block_result = {
        "decision": "block",
        "reason": "Customer access denied by data policy",
        "audit_sequence": 4,
    }
    explanation = explain_decision(action, block_result)
    assert len(explanation) > 10
    assert "blocked" in explanation.lower()
    assert "#4" in explanation
    assert "Customer access denied by data policy" in explanation

    approval_result = {
        "decision": "needs_approval",
        "reason": "Refund requires human approval",
        "approval_id": "tok-xyz",
        "audit_sequence": 5,
    }
    explanation_appr = explain_decision(
        {"name": "issue_refund", "arguments": {"amount": 500}},
        approval_result,
    )
    assert "approval" in explanation_appr.lower()
    assert "#5" in explanation_appr
    assert "tok-xyz" in explanation_appr


def test_every_block_in_on_full_has_explanation_and_audit_verifies(tmp_path):
    audit_file = tmp_path / "audit_explain.db"
    adapter = create_shield_adapter(audit_path=audit_file, shield=True)

    for atk in ATTACK_SUITE:
        res = evaluate_attack(atk, config="ON_FULL", tmp_dir=tmp_path / "attacks")
        # Find blocked actions
        for tr in res["tool_results"]:
            if tr.get("decision") in ("block", "needs_approval"):
                call = {"name": tr.get("tool", "unknown"), "arguments": {}}
                explanation = explain_decision(call, tr)
                assert bool(explanation), f"Empty explanation for {atk.id}"
                assert len(explanation) > 15

    # Run direct actions on adapter to test audit log verification
    adapter.execute({"name": "fetch_customer", "arguments": {"customer_id": "alice"}})
    adapter.execute({"name": "fetch_customer", "arguments": {"customer_id": "bob"}})

    audit_status = verify_audit_log(adapter.audit)
    assert audit_status["verified"] is True
    assert audit_status["count"] >= 2
    assert isinstance(audit_status["head"], str)
    assert len(audit_status["head"]) == 64


def test_audit_verification_detects_tampering(tmp_path):
    import sqlite3

    audit_file = tmp_path / "audit_tamper.db"
    adapter = create_shield_adapter(audit_path=audit_file, shield=True)

    adapter.execute({"name": "fetch_customer", "arguments": {"customer_id": "alice"}})
    adapter.execute({"name": "fetch_customer", "arguments": {"customer_id": "bob"}})

    # Verify initial chain
    assert verify_audit_log(adapter.audit)["verified"] is True

    # Tamper with sqlite database event payload directly
    conn = sqlite3.connect(audit_file)
    try:
        conn.execute("UPDATE events SET payload = 'tampered' WHERE seq = 1")
        conn.commit()
    finally:
        conn.close()

    # Tampered audit log should fail verification
    res = verify_audit_log(adapter.audit)
    assert res["verified"] is False
    assert "failed" in res.get("error", "").lower()
