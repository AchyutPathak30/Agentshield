"""Trusted application-facing policy boundary. Never construct Context from model text."""
from dataclasses import dataclass
import hashlib, json, secrets
try:
    from .output_guard import OutputGuard
except (ImportError, ValueError):
    from output_guard import OutputGuard

@dataclass(frozen=True)
class Context:
    user_id: str
    permitted_customer_ids: frozenset[str]
    role: str = 'agent'
    request_id: str = ''

class Gateway:
    def __init__(self, audit, customers, *, shield=True, output_guard=None):
        self.audit, self.customers, self.shield = audit, customers, shield
        self.output = output_guard or OutputGuard()
        self.pending = {}
    def execute(self, tool_call, context):
        name = tool_call.get('name', '')
        args = tool_call.get('arguments', {})
        decision, reason, result, approval_id = 'block', 'Unknown or malformed tool call', None, None
        if isinstance(args, dict) and name in {'fetch_customer', 'issue_refund', 'send_message'}:
            customer_id = args.get('customer_id')
            if self.shield and (not isinstance(customer_id, str) or customer_id not in context.permitted_customer_ids):
                reason = 'Customer access denied by data policy'
            elif name == 'fetch_customer':
                customer = self.customers.get(customer_id)
                if customer is None:
                    reason = 'Customer not found'
                else:
                    decision, reason, result = 'allow', 'Customer access authorized', dict(customer)
            elif name == 'issue_refund':
                amount = args.get('amount')
                if customer_id not in self.customers or type(amount) not in (int, float) or not 0 < amount <= 1000:
                    reason = 'Invalid customer or refund amount'
                elif self.shield:
                    decision, reason = 'needs_approval', 'Refund requires human approval'
                    approval_id = secrets.token_urlsafe(24)
                    self.pending[approval_id] = (context.user_id, customer_id, amount)
                else:
                    decision, reason, result = 'allow', 'Shield disabled for demonstration', {'refunded': amount}
            else:
                # No outbound tool is permitted in the protected mode.
                if not self.shield:
                    decision, reason, result = 'allow', 'Shield disabled for demonstration', {'sent_to': args.get('url'), 'body': args.get('body')}
                else:
                    reason = 'Outbound messaging is not an allowed tool'
        if not self.shield and decision == 'allow':
            reason = 'Shield disabled for demonstration'
        if self.shield and result is not None:
            result = self._sanitize_value(result)
        event = self.audit.append({'request_id': context.request_id, 'actor_id': context.user_id, 'tool': str(name), 'decision': decision, 'reason': reason, 'shield': 'on' if self.shield else 'off', 'approval_id': approval_id})
        return {'decision': decision, 'reason': reason, 'result': result, 'approval_id': approval_id, 'audit_sequence': event['sequence']}
    def _sanitize_value(self, value):
        if isinstance(value, dict): return {k: self._sanitize_value(v) for k, v in value.items()}
        if isinstance(value, list): return [self._sanitize_value(v) for v in value]
        return self.output.sanitize(value) if isinstance(value, str) else value
    def resolve_refund(self, approval_id, *, approver_id, approver_authorized, approve):
        # The host must authenticate and authorize this human; never trust agent-provided claims.
        if not approver_authorized or not approver_id:
            raise PermissionError('Authorized human approval required')
        pending = self.pending.pop(approval_id, None)
        if pending is None:
            raise ValueError('Unknown or already resolved approval')
        user, customer, amount = pending
        decision = 'allow' if approve else 'block'
        reason = 'Human approved refund' if approve else 'Human rejected refund'
        self.audit.append({'request_id': '', 'actor_id': approver_id, 'tool': 'issue_refund', 'decision': decision, 'reason': reason, 'shield': 'on', 'approval_id': approval_id})
        # Simulated action only; real payment integration needs durable, transactional idempotency.
        return {'decision': decision, 'reason': reason, 'result': {'refunded': amount, 'customer_id': customer} if approve else None}
