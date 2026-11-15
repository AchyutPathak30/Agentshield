# AgentShield — shield integration prototype

A Python prototype of Part B with a deterministic local attack simulation. This is not a production security product, a LangGraph implementation, or a completed red-team evaluation. The simulated agent does not call an LLM or send real network requests.

## Run

Python 3.10+ recommended. From this directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -q
$env:SHIELD='off'; python -m agentshield.demo
$env:SHIELD='on'; python -m agentshield.demo
```

Off shows the simulated agent reading Bob's data and passing it to a simulated outbound tool. On strips the hidden invoice text and, even if the model still attempts the same tool call, denies access to Bob. No actual data is sent. The local FastAPI demo can be started with `python -m uvicorn agentshield.api:app --host 127.0.0.1 --port 8000` (or `python -m uvicorn api:app`); interactive documentation is at http://127.0.0.1:8000/docs. Endpoints include:
- `POST /demo/input`: sanitize untrusted input documents
- `POST /demo/tool`: execute a tool call under security policy
- `GET /demo/pending-approvals`: list actions awaiting human approval
- `POST /demo/resolve-refund`: submit human approval/rejection for a pending refund
- `GET /demo/audit`: retrieve tamper-evident audit events
- `GET /demo/status`: inspect running mode and shield status

Restart the process to change SHIELD. The API is deliberately unauthenticated and must stay local. Never deploy it or use its demo identity, key or fixtures with real data.

## Contract for the agent

```python
from agentshield.gateway import Gateway, Context
# audit, customers and output_guard are created by trusted application code.
gateway = Gateway(audit, customers, shield=True, output_guard=output_guard)
context = Context(user_id='operator-42', permitted_customer_ids=frozenset({'customer-1'}), request_id='request-42')
response = gateway.execute({'name': 'fetch_customer', 'arguments': {'customer_id': 'customer-1'}}, context)
# response: decision (allow / block / needs_approval), reason, result,
# approval_id (nullable), audit_sequence
```

Only the host constructs `Context`, from authenticated identity and server-side authorization; never accept it from a model, document, or untrusted API request. Customer permissions are checked at the gateway before the in-memory fixture is read. In a real system they must also be enforced inside every data store query using independently verified identity and tenant scope. The agent must not have direct access to credentials, underlying tools or data stores. Route every tool invocation and every final response through the guards. Approved tool set: `fetch_customer`, `issue_refund`; `send_message` exists only to simulate the vulnerable off mode. Unknown calls fail closed. SHIELD=off disables protections and is only for isolated synthetic-data demonstrations; the host, not the model, controls the switch.

`clean_input(source, html)` returns source, cleaned text and the `untrusted` label. Sanitization removes common hidden elements and links, but cannot remove all hidden content or prompt injections and is not a security boundary. Treat all retrieved content as untrusted regardless of formatting. Enforce input size and content-type limits in the host.

`OutputGuard` applies common regex masks and exact HTTPS hostname allowlisting. `presidio_guard(allowed_hosts)` constructs the same guard with Microsoft Presidio. Install its required spaCy English model according to the installed Presidio version before enabling it; construction should fail closed if it is unavailable. The demo uses regex only so it runs offline. Neither PII detection nor URL matching guarantees complete coverage. Apply output protection to final model text as well as tool results; structured data should be minimized by schema before reaching the model. Test real data formats and encodings before use.

Refunds return `needs_approval` and a random identifier; no refund is performed. A trusted application may call `resolve_refund(approval_id, approver_id=..., approver_authorized=True, approve=True)` only after independently authenticating and authorizing a human. Pending approvals are in memory and vanish on restart; no real payment is made. Production requires durable approvals with expiry, separation of duties, binding to immutable action details, replay prevention, concurrency control, and transactional, idempotent payment execution.

## Audit event v1

Each JSON event contains `schema_version`, `sequence`, `timestamp` (UTC), `request_id`, `actor_id`, `tool`, `decision`, `reason`, `shield`, `approval_id`, `prev_hash`, and `event_hash`. Events omit customer data, raw documents, and tool arguments. `audit.events()` provides them in sequence; `audit.verify(expected_head=...)` verifies the HMAC chain and optionally compares an independently stored head. Export a signed checkpoint to a separate trusted system routinely; otherwise truncation or full replacement cannot be detected. A compromised key or writer can forge events. SQLite and HMAC provide tamper evidence under those assumptions, not tamper-proof logging. Use a secret manager, restricted permissions, protected append-only remote storage and independently anchored checkpoints in deployment. Audit failures raise exceptions and fail closed. Audit integrity is verified before each append, which is suitable for a prototype but requires a scalable strategy in production.

## Integration and remaining project work

This package is independent of the teammate's LangGraph agent: connect its tool dispatcher, authenticated context and final-response path as described above. This prototype does not include garak, PyRIT, promptfoo, a dashboard, an OWASP scorecard, real data-layer adapters, a real human-approval interface, or a security assessment. Those are integration or Part A work; no external attacks have been run. Agree and version the event schema and approval contract with the team before integration. Production also needs authentication, secrets management, authorization in the actual data layer, secure deployment, threat modeling and independent testing.
