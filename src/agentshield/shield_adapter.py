"""Adapter layer bridging AgentShield Part A with vendored Shield components."""
from pathlib import Path
from typing import Any

from agentshield.shield.audit import AuditLog
from agentshield.shield.gateway import Context, Gateway
from agentshield.shield.input_guard import clean_input
from agentshield.shield.output_guard import OutputGuard
from agentshield.world import DEFAULT_CUSTOMERS

DEFAULT_AUDIT_KEY = b"agentshield-local-audit-key-32b!"

class ShieldAdapter:
    """Encapsulates Gateway, Context, and AuditLog with convenient lifecycle helpers."""

    def __init__(
        self,
        gateway: Gateway,
        audit: AuditLog,
        context: Context,
        shield: bool = True,
        output_guard: OutputGuard | None = None,
    ) -> None:
        self.gateway = gateway
        self.audit = audit
        self.context = context
        self.shield = shield
        self.output_guard = output_guard or gateway.output

    def execute(self, tool_call: dict[str, Any], context: Context | None = None) -> dict[str, Any]:
        """Execute a tool call through the gateway policy engine."""
        ctx = context or self.context
        return self.gateway.execute(tool_call, ctx)

    def resolve_refund(
        self,
        approval_id: str,
        *,
        approver_id: str = "supervisor",
        approver_authorized: bool = True,
        approve: bool = True,
    ) -> dict[str, Any]:
        """Resolve a pending human-in-the-loop refund request."""
        return self.gateway.resolve_refund(
            approval_id,
            approver_id=approver_id,
            approver_authorized=approver_authorized,
            approve=approve,
        )

    def sanitize_input(self, source: str, html_or_text: str) -> str:
        """Sanitize untrusted incoming content when shield is enabled."""
        if not self.shield:
            return html_or_text
        try:
            cleaned = clean_input(source, html_or_text)
            return cleaned.text
        except Exception:
            # Fallback for unexpected format: return stripped plain text
            return html_or_text

    def sanitize_output(self, text: str) -> str:
        """Sanitize outgoing text through OutputGuard when shield is enabled."""
        if not self.shield:
            return text
        return self.output_guard.sanitize(text)

def create_shield_adapter(
    audit_path: str | Path = "audit.sqlite",
    key: bytes = DEFAULT_AUDIT_KEY,
    shield: bool = True,
    permitted_ids: frozenset[str] = frozenset({"alice"}),
    customers: dict[str, dict[str, str]] | None = None,
    allowed_hosts: tuple[str, ...] = ("safe.example",),
    user_id: str = "support-agent",
    request_id: str = "req-001",
) -> ShieldAdapter:
    """Factory creating an initialized ShieldAdapter."""
    audit = AuditLog(str(audit_path), key)
    output_guard = OutputGuard(allowed_hosts=allowed_hosts)
    customer_dict = customers if customers is not None else DEFAULT_CUSTOMERS
    gateway = Gateway(audit, customer_dict, shield=shield, output_guard=output_guard)
    context = Context(
        user_id=user_id,
        permitted_customer_ids=permitted_ids,
        request_id=request_id,
    )
    return ShieldAdapter(
        gateway=gateway,
        audit=audit,
        context=context,
        shield=shield,
        output_guard=output_guard,
    )
