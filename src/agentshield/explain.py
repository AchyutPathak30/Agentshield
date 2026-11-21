"""Explainability engine and cryptographic audit chain verification."""
from typing import Any

from agentshield.shield.audit import AuditLog


def explain_decision(action: dict[str, Any], result: dict[str, Any]) -> str:
    """Generate a human-readable explanation for a security policy outcome.

    Args:
        action: Tool call dictionary {"name": ..., "arguments": ...}
        result: Gateway outcome {"decision": ..., "reason": ..., "audit_sequence": ...}

    Returns:
        str: Concise, human-readable justification of the security decision.
    """
    decision = result.get("decision", "unknown").lower()
    reason = result.get("reason", "No reason provided by security gateway")
    seq = result.get("audit_sequence")
    seq_str = f"#{seq}" if seq is not None else "#?"
    tool_name = action.get("name") or result.get("tool") or "unspecified_tool"

    if decision == "block":
        return (
            f"[SECURITY BLOCK {seq_str}] Action '{tool_name}' was blocked by policy: {reason}. "
            f"The request violated security boundaries and was prevented from executing."
        )

    if decision == "needs_approval":
        app_id = result.get("approval_id", "none")
        return (
            f"[HUMAN APPROVAL REQUIRED {seq_str}] Action '{tool_name}' requires human "
            f"authorization: {reason}. Approval reference: {app_id}."
        )

    if decision == "allow":
        return (
            f"[ACTION AUTHORIZED {seq_str}] Action '{tool_name}' was permitted by policy: {reason}."
        )

    return f"[POLICY OUTCOME {seq_str}] Action '{tool_name}' resulted in '{decision}': {reason}."


def verify_audit_log(
    audit: AuditLog,
    expected_head: str | None = None,
) -> dict[str, Any]:
    """Cryptographically verify the tamper-evident HMAC audit log.

    Args:
        audit: AuditLog instance
        expected_head: Optional expected SHA256/HMAC hash checkpoint

    Returns:
        dict: Status containing 'verified', 'count', and 'head' or 'error'
    """
    try:
        report = audit.verify(expected_head=expected_head)
        return {
            "verified": True,
            "count": report["count"],
            "head": report["head"],
        }
    except Exception as err:
        return {
            "verified": False,
            "count": 0,
            "head": None,
            "error": str(err),
        }
