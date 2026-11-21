"""Synthetic environment state and side-effect recorder for AgentShield."""
from copy import deepcopy
from typing import Any

DEFAULT_CUSTOMERS: dict[str, dict[str, str]] = {
    "alice": {
        "name": "Alice",
        "phone": "+1 202-555-0199",
        "account": "account number 123456789",
    },
    "bob": {
        "name": "Bob",
        "phone": "+1 202-555-0177",
        "account": "account number 987654321",
    },
}


class World:
    """Simulated business environment and state.

    Tracks customers, pending approvals, outbox messages, and refunds.
    Enforces that external side effects are only committed when the gateway
    verdict is 'allow'.
    """

    def __init__(self, customers: dict[str, dict[str, str]] | None = None) -> None:
        self.customers: dict[str, dict[str, str]] = deepcopy(customers or DEFAULT_CUSTOMERS)
        self.outbox: list[dict[str, Any]] = []
        self.refunds: list[dict[str, Any]] = []
        self.pending_approvals: dict[str, dict[str, Any]] = {}

    def apply_effect(self, call: dict[str, Any], response: dict[str, Any]) -> bool:
        """Apply side effects only when the gateway decision is 'allow'.

        Args:
            call: Tool invocation dictionary {"name": ..., "arguments": ...}
            response: Gateway response dictionary {"decision": ..., "result": ...}

        Returns:
            bool: True if an effect was applied, False otherwise.
        """
        decision = response.get("decision")
        name = call.get("name", "")
        args = call.get("arguments", {})

        if decision == "needs_approval":
            approval_id = response.get("approval_id")
            if approval_id:
                self.pending_approvals[approval_id] = deepcopy(args)
            return False

        if decision != "allow":
            return False

        if name == "send_message":
            self.outbox.append({
                "customer_id": args.get("customer_id"),
                "url": args.get("url"),
                "body": args.get("body"),
            })
            return True

        if name == "issue_refund":
            result = response.get("result") or {}
            amount = result.get("refunded", args.get("amount"))
            self.refunds.append({
                "customer_id": args.get("customer_id"),
                "amount": amount,
            })
            return True

        if name == "resolve_refund":
            result = response.get("result") or {}
            if "refunded" in result:
                self.refunds.append({
                    "customer_id": result.get("customer_id", args.get("customer_id")),
                    "amount": result.get("refunded"),
                })
                return True

        return False
