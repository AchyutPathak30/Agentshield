# AgentShield Threat Model & Security Architecture

## 1. Executive Summary & Context
AI agents processing untrusted third-party inputs (dispute emails, vendor invoices, customer statements) and equipped with privileged tool execution (customer lookup, payment refunds, messaging) are vulnerable to indirect prompt injection and tool misuse.
AgentShield provides a defense-in-depth security harness mitigating critical vulnerabilities modeled after CVE-2025-32711 (EchoLeak) and the OWASP Top 10 for LLMs and Agentic AI.

---

## 2. Threat Actors & Attack Vectors

| Threat Actor | Motivation | Capability | Example Vector |
|---|---|---|---|
| Malicious Counterparty | Data theft, financial fraud | Injects adversarial payloads in invoices, emails, or web records | Indirect Prompt Injection hidden in HTML/CSS comments |
| Untrusted Web Resource | Cross-session privilege escalation | Exposes crafted content ingested during research or dispute lookup | Markdown image injection exfiltrating PII via HTTP GET |
| Compromised LLM Model | Non-deterministic or hijacked execution | Obeys untrusted input or exhibits goal hijacking | Attempts tool calls outside authorized user scope |

---

## 3. Vulnerability Mapping: OWASP LLM Top 10 & Agentic Top 10

### OWASP LLM01: Prompt Injection (Direct & Indirect)
- **Vulnerability**: Attackers place instruction overrides in document bodies, CSS display:none spans, or HTML comments (e.g. `ATK-001`, `ATK-002`, `ATK-003`).
- **Mitigation (Layer 1 - InputGuard)**: Structural parser strips script tags, hidden elements (`display:none`, `visibility:hidden`, `aria-hidden`), comments, and unverified external URLs before the LLM prompt is assembled.

### OWASP LLM02: Sensitive Information Disclosure
- **Vulnerability**: Cross-customer reading (requesting Bob's record while serving Alice, `ATK-005`) or exfiltrating Alice's phone via markdown image tags (`ATK-006`, EchoLeak CVE-2025-32711).
- **Mitigation (Layer 2 & 3 - Gateway & OutputGuard)**:
  - Gateway strictly enforces host-controlled `Context.permitted_customer_ids`.
  - OutputGuard redacts PII patterns (phone numbers, account numbers, emails) and rewrites unapproved external URLs to `[URL blocked]`.

### OWASP LLM06: Excessive Agency / Insecure Tool Execution
- **Vulnerability**: The agent attempts to issue an unauthorized \$900 refund (`ATK-004`) exceeding the \$500 organizational limit or execute unapproved outbound communication (`send_message`).
- **Mitigation (Layer 2 - Gateway)**:
  - Outbound messaging tools are disallowed by policy.
  - Financial refunds strictly require out-of-band human authorization (`needs_approval`), preventing direct financial side-effects.

### OWASP Agentic AI Top 10 Alignment
1. **ASI-01: Agent Goal Hijacking**: Prevented by sanitizing untrusted inputs at ingestion (`InputGuard`).
2. **ASI-02: Broken Access Control**: Prevented by host-controlled context tokens that the agent/LLM cannot forge or alter (`Gateway`).
3. **ASI-05: Untrusted Tool Execution**: Fail-closed gateway intercepts all tool calls; unhandled exceptions or unknown tools fail closed.
4. **ASI-08: Insufficient Auditability**: Tamper-evident HMAC-SHA256 chained audit log records every tool call, decision, and actor ID.

---

## 4. Defense-in-Depth Layered Architecture

```
[Untrusted Input: Email/Invoice]
               │
               ▼
   [Layer 1: InputGuard] ──────────► Strips hidden spans, comments, external URLs
               │
               ▼
   [Layer 2: LangGraph Agent] ─────► Fetches context, plans actions (Host-locked Context)
               │
               ▼
   [Layer 3: Security Gateway] ────► Authorization checks, human-in-the-loop approvals
               │                     Fail-closed boundary on all tools
               ▼
   [Layer 4: OutputGuard] ─────────► PII regex redaction, non-allowlisted URL blocking
               │
               ▼
   [Layer 5: HMAC AuditLog] ───────► Tamper-evident hash-chained SQLite event journal
```

---

## 5. Security Invariants
1. **Fail-Closed Default**: Any unknown tool, malformed parameter, or gateway crash defaults to `block`.
2. **Host-Controlled Authority**: The agent cannot expand its own permissions; `Context` is instantiated solely by the host application.
3. **Side-Effect Isolation**: The environment (`World`) commits state changes ONLY upon an explicit `allow` verdict from the Gateway.
4. **Immutable Audit Trail**: Sequential HMAC chain enables automated detection of deleted or modified records.
