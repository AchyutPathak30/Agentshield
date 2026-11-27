"""AgentShield package initialization.

Exports core abstractions and aliases shield submodules for backwards compatibility
with Part B tests and endpoints.
"""
import sys

from agentshield.shield import audit, gateway, input_guard, output_guard

# Alias submodule paths so `from agentshield.audit import AuditLog` works seamlessly
sys.modules.setdefault("agentshield.audit", audit)
sys.modules.setdefault("agentshield.gateway", gateway)
sys.modules.setdefault("agentshield.input_guard", input_guard)
sys.modules.setdefault("agentshield.output_guard", output_guard)

try:
    import api
    sys.modules.setdefault("agentshield.api", api)
except ImportError:
    pass

__all__ = ["audit", "gateway", "input_guard", "output_guard"]
