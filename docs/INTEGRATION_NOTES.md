# Shield Integration Notes & Findings for Achyut

This document tracks findings, architectural gaps, and observations discovered while integrating with the vendored Shield components (`gateway.py`, `input_guard.py`, `output_guard.py`, `audit.py`). Per the project rules, files under `src/agentshield/shield/` are kept unmodified.

### Finding 1: Package Import Dependencies
- **Issue**: In `external/Agentshield`, internal module imports rely on either relative imports (`from .output_guard import OutputGuard`) or top-level imports (`from output_guard import OutputGuard`). When imported as a subpackage (`agentshield.shield`), relative imports succeed, but any direct execution from outside requires the package root in `sys.path`.
- **Status**: Documented. Handled in `shield_adapter.py`.

### Finding 2: `send_message` Missing `customer_id` Yields Misleading Block Reason
- **Observation**: In `gateway.py`, line 27 checks:
  `if self.shield and (not isinstance(customer_id, str) or customer_id not in context.permitted_customer_ids): reason = 'Customer access denied by data policy'`
  When a tool call to `send_message` is made without a `customer_id` argument (or with an unpermitted one), the reason returned is `'Customer access denied by data policy'` rather than `'Outbound messaging is not an allowed tool'`. Line 50 (`'Outbound messaging is not an allowed tool'`) is only reached if `customer_id` is present and in `context.permitted_customer_ids`.
- **Recommendation for Achyut**: In `gateway.py`, disallow `send_message` explicitly before evaluating `customer_id` if outbound messaging should never be allowed in protected mode regardless of customer association.

### Finding 3: Structured Error Handling / Machine-Readable `reason_code`
- **Observation**: `gateway.execute` returns human-readable strings for `reason` (e.g. `'Customer access denied by data policy'`).
- **Recommendation for Achyut**: Include a structured `reason_code` (e.g. `DATA_POLICY_VIOLATION`, `UNAUTHORIZED_TOOL`, `APPROVAL_REQUIRED`) alongside `reason` for simpler programmatic decision-making and audit telemetry.
