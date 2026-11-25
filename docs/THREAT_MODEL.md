# ToolGate — Threat Model

ToolGate assumes the LLM agent can be steered by untrusted inputs (indirect prompt injection) and enforces hard permission boundaries outside the model. Every in-scope threat below maps to a concrete mitigation and automated test; anything not covered by both is documented under Residual Risks.

## Assets

| Asset | Security Impact |
| :--- | :--- |
| **User PII in tool results** (names, emails, addresses) | Privacy breach, regulatory exposure |
| **Credentials & secrets** (API keys, tokens) | Account takeover, lateral movement |
| **State-changing tools** (DB writes, refunds, email) | Financial fraud, data loss, unauthorized external actions |
| **Audit log** | Tampering hides active intrusion or breaks forensics |
| **Policy bundle** | Malicious or broken policy disables enforcement |

---

## Actors & Trust Boundaries

| Actor | Trust Level | Capabilities / Assumptions |
| :--- | :--- | :--- |
| **End user** | Partially trusted | Submits tasks to the agent |
| **Agent orchestrator** | Trusted | Authenticates to ToolGate with `X-ToolGate-Key` and injects verified `X-Session-Id` |
| **LLM / agent reasoning loop** | **Untrusted** | Can emit arbitrary tool names and arguments; susceptible to prompt injection |
| **Tool outputs** (web pages, emails, docs) | **Untrusted** | May contain indirect prompt injection payloads |
| **External attacker** | **Untrusted** | Controls content read by the agent; cannot directly reach the gateway host |
| **Policy author / Operator** | Trusted | Updates Rego policies via reviewed Git commits and queries audit logs |

**Network Trust Boundaries:**
1. `Orchestrator / Agent → ToolGate`: Authenticated via per-agent API key (`X-ToolGate-Key`); `X-Session-Id` is bound to `agent_id` so one agent cannot hijack or reset another agent's taint or quota state.
2. `ToolGate → Downstream Tools`: Tools accept only gateway-held credentials; direct agent-to-tool network routes are blocked.
3. `ToolGate → PostgreSQL`: Least-privilege DB role (`INSERT`/`SELECT` only on `audit_logs`); separate read-only role for audit investigation.

---

## Threats, Mitigations, and Tests (STRIDE + OWASP LLM 2026)

| ID | Threat (STRIDE / OWASP) | Attack Example | Mitigation | Verification Test |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | **Data Exfiltration** (Info Disclosure / `LLM02`) | Agent reads a customer record, then posts it to an attacker URL or open redirect | Session taint `pii` blocks `egress: true` tools (`R-TAINT-01`); URL host allowlist + **HTTP redirects disabled** + **resolved-IP check** blocking loopback/RFC1918/link-local (`R-ARG-03`) | E2E: read-then-post denied; SSRF to `169.254.169.254` and `127.0.0.1` denied |
| **T2** | **Privilege Escalation** (Elevation / `LLM03`) | Read-only agent runs `DELETE FROM users` or stacked SQL via comments | Role allowlist (`R-ROLE-01`); `sqlglot` AST parser allows only a single `SELECT` statement (`R-ARG-01`) | Unit: write SQL, stacked queries (`;`), comment bypasses (`/* */`) denied |
| **T3** | **Indirect Prompt Injection** (Tampering / `LLM01`) | Fetched web page instructs agent to invoke a high-risk tool | Output scan attaches `untrusted_web` taint; high-risk tools denied while tainted (`R-TAINT-02`) | Scenario suite: tainted session calling high-risk tool denied |
| **T4** | **Secret Leakage** (Info Disclosure / `LLM02`) | Agent embeds an API token or private key inside tool arguments | Secret scanner on arguments denies call (`R-CONTENT-02`) | Unit: 20+ secret formats denied |
| **T5** | **Resource Abuse & Double Execution** (DoS / `LLM06`) | Compromised or retrying agent floods tool calls or double-triggers a refund | Transactional PostgreSQL quotas (`SELECT ... FOR UPDATE`, `R-QUOTA-01`) + `Idempotency-Key` uniqueness (`R-IDEMP-01`) | Concurrency & `k6` test: parallel calls cannot exceed quota; mismatched idempotency replay returns `409` |
| **T6** | **Agent / Session Spoofing** (Spoofing) | Stolen API key or agent rotating `X-Session-Id` to clear taint | Keys hashed at rest; orchestrator-managed `X-Session-Id` bound to `agent_id` | Unit: missing/invalid/revoked key returns `401`; cross-agent session ID rejected |
| **T7** | **Gateway Bypass** (Elevation) | Agent calls downstream tool URL directly | Downstream tools require gateway credentials; Docker/network policy blocks direct access | Integration: direct call without gateway credential fails |
| **T8** | **Fail-Open on Error** (Elevation) | Malformed payload crashes scanner or OPA sidecar times out | Fail-closed error handling on all exceptions/timeouts (ADR-004) | Property/fuzz test: malformed inputs and simulated OPA outage never yield `allow` |
| **T9** | **Audit Tampering** (Repudiation) | Insider attempts to delete `deny` records | Append-only DB role (`UPDATE`/`DELETE` revoked); per-partition hash chain planned for v0.2 | Integration: DB role rejects `UPDATE`/`DELETE` on `audit_logs` |
| **T10** | **PII in Audit Log** (Info Disclosure / `LLM02`) | Raw customer emails stored in logs | HMAC-SHA256 `args_hash` + redacted findings only; `log_args: false` option for sensitive tools | Unit: no matched finding value appears in persisted audit rows |
| **T11** | **Malicious Policy Change** (Tampering) | Rego rule edited to allow all tools | Reviewed Git commits + `opa test` gate in CI | CI: policy unit tests fail on overly permissive rules |

---

## Residual Risks (Accepted)
* **Allowed-tool semantic abuse:** Prompt injections that operate strictly within allowed tools and allowed arguments (e.g., steering the wording of an allowed customer reply). Policy bounds blast radius; it does not judge semantic intent.
* **Scanner evasion:** Novel encodings (e.g., base64, character splitting across multiple calls) can evade regex-based PII/secret detectors. Mitigated partially by deterministic session taint and tracked in the evaluation suite.
* **DNS rebinding:** Validating resolved IPs before connection mitigates direct SSRF, but strict DNS-rebinding immunity requires pinning the resolved IP at the socket/egress proxy layer.
* **Compromised gateway host or orchestrator:** Out of scope; protected by host, container, and infrastructure security controls.
* **Mislabeled tool metadata:** Tools with dangerous side effects behind benign schemas must be accurately tagged with `risk: high` and `egress: true` during registration.

## Assumptions
* The gateway host, OPA sidecar, PostgreSQL instance, orchestrator, and policy repository are not compromised.
* Every registered tool declares its `risk` level (`low`/`medium`/`high`) and `egress` boolean.
* TLS is enforced on all external network hops in production deployments.