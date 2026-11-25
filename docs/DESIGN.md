# ToolGate — LLM Tool-Call Security Gateway: Design Doc

ToolGate is a reverse proxy between AI agents and the tools they invoke (REST APIs and MCP servers). It evaluates every tool call against declarative Rego policies, enforces deterministic argument and session-taint controls, and writes an explainable audit record to PostgreSQL. It limits what a compromised agent can do; it does not attempt to detect every prompt injection.

## Implementation Status (v0.1 MVP vs. v0.2 Roadmap)

| Capability | Status | Scope Notes |
| :--- | :--- | :--- |
| HTTP Tool Proxy (`/v1/tools/{server}/{tool}/invoke`) | **Implemented (v0.1)** | FastAPI async reverse proxy with API-key auth and role mapping |
| OPA / Rego Policy Engine | **Implemented (v0.1)** | OPA sidecar over localhost HTTP; fail-closed on timeout/error |
| Deterministic Argument Guards | **Implemented (v0.1)** | `sqlglot` AST check (read-only SQL), SSRF IP/redirect guard, host allowlist |
| PII & Secret Scanner + Redaction | **Implemented (v0.1)** | Input/output pattern scanning with span masking |
| Session Taint & Transactional Quotas | **Implemented (v0.1)** | Per-session taint labels; atomic Postgres quotas (`SELECT ... FOR UPDATE`) & `Idempotency-Key` |
| PostgreSQL Audit Log & Query API | **Implemented (v0.1)** | Append-only role, UUIDv7 `audit_id`, indexed forensic queries |
| Scenario Suite, CI & `k6` Benchmark | **Implemented (v0.1)** | `pytest`, `opa test`, curated replay suite, `k6` latency test |
| MCP Streamable HTTP Transport (`/mcp/{server}`) | **Planned (v0.2)** | JSON-RPC 2.0 `tools/call` interception and role-filtered `tools/list` |
| Tamper-Evident Hash Chain & Verification API | **Planned (v0.2)** | Per-partition hash chain with checkpoint anchors (`/v1/audit/verify`) |
| Hot Policy Reload & Partition Retention | **Planned (v0.2)** | Validated bundle reload (`/v1/admin/policies/reload`) and partitioned retention |
| Live Agent Benchmark Adapter | **Planned (v0.2)** | InjecAgent / AgentDojo end-to-end harness adapter |

---

## Goals and Non-Goals

### Goals
1. **Enforce least privilege on agent tool calls:** Every call is allowed, denied, or redacted by an explicit, versioned Rego policy.
2. **Stop cross-call data exfiltration:** Track sensitive data touched during a session (**session taint**) and block subsequent egress calls.
3. **Explain every decision:** Record which rule fired, which argument path matched, and a human-readable reason.
4. **Maintain a privacy-safe, verifiable audit trail:** Support incident investigation without storing raw secrets or unredacted PII.
5. **Keep overhead low:** Target $p99$ gateway latency overhead $\le 15\text{ ms}$ for rule-only checks (excluding downstream tool execution).

### Non-Goals
* Detecting every prompt injection. Pattern detection is defense-in-depth; deterministic policy carries the security guarantee.
* Inspecting traffic between the agent and the LLM provider (prompts and completions).
* Securing the downstream tools themselves or building a multi-tenant SaaS control plane.
* Production cluster hardening beyond a single-node Docker Compose deployment.

---

## Requirements

### Functional
| ID | Requirement |
| :--- | :--- |
| **F1** | Proxy HTTP/JSON tool endpoints (v0.1) and MCP Streamable HTTP tool calls (v0.2). |
| **F2** | Authenticate each agent with an API key mapped to an identity and role. |
| **F3** | Evaluate each call against OPA/Rego policies; return `allow`, `deny`, or `redact`. |
| **F4** | Validate arguments deterministically (SQL AST, SSRF IP/redirect checks) and scan inputs/outputs for PII, secrets, and injection patterns. |
| **F5** | Track per-session taint labels and enforce transactional quotas and idempotency keys. |
| **F6** | Write one audit record per decision with a gateway-generated UUIDv7 `audit_id`, `rule_id`, and `reason`. |
| **F7** | Query audit records by session, agent, tool, decision, and rule ID. |
| **F8** | Version policy bundles and stamp every decision with `policy_version` (hot-reload in v0.2). |

### Non-Functional
| Area | Target |
| :--- | :--- |
| **Latency overhead** | $p50 \le 5\text{ ms}$, $p99 \le 15\text{ ms}$ (rules + sidecar evaluation, excluding tool execution) |
| **Throughput** | $\ge 300\text{ calls/s}$ on a single local Docker node |
| **Failure mode** | Fail closed: any gateway, scanner, OPA, or DB error $\rightarrow$ `deny` (unless tool is explicitly marked `fail_open: true` and `risk: low`) |
| **Audit durability** | `deny` decisions are committed synchronously before returning the response |
| **Privacy** | Best-effort redaction of detected PII/secrets; raw payloads are never logged unredacted; `args_redacted` can be disabled per tool |
| **Tests** | $\ge 80\%$ line coverage on policy, detector, and core proxy modules |

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / Orchestrator"] -->|X-ToolGate-Key + X-Session-Id| Auth["FastAPI Gateway<br/>Auth & Idempotency"]
    Auth --> Detectors["Deterministic Guards & Scanners<br/>sqlglot AST · SSRF · PII/Secrets"]
    Detectors --> OPA["OPA Sidecar<br/>Rego Policy Engine"]
    State[("PostgreSQL<br/>Taint · Quotas · Audit Log")] <-->|Read Taint / Atomic Quota| OPA
    OPA -->|DENY| Audit["Audit Writer<br/>UUIDv7 · HMAC-SHA256"]
    OPA -->|ALLOW / REDACT| Tools["Downstream Tools<br/>REST APIs / MCP Servers"]
    Tools -->|Tool Result| OutScan["Output Scanner<br/>Redact & Update Taint"]
    OutScan --> Audit
    Audit --> State
    OutScan --> Agent
```

ToolGate runs as a **Python (FastAPI) service** paired with an **OPA sidecar** (`openpolicyagent/opa`) over localhost HTTP and **PostgreSQL 16** in Docker Compose. Agents can reach tools only through ToolGate; network rules block direct agent-to-tool traffic.

### Request Path
1. **Auth & Session Binding:** Map `X-ToolGate-Key` to `(agent_id, role)`. Unknown or revoked keys fail immediately (`401`). Bind `X-Session-Id` (injected by the trusted orchestrator, never the LLM) to `agent_id` to prevent cross-agent session hijacking.
2. **Idempotency Check (Mutating Tools):** If `Idempotency-Key` is present, look up `(agent_id, key)` in PostgreSQL. If found with a matching `args_hash`, return the original cached decision without re-executing. If found with a *different* `args_hash`, return `409 Conflict`.
3. **Deterministic Guards & Input Scan:** Run structural checks (`sqlglot` AST verification for SQL tools; URL/resolved-IP validation with redirects disabled for HTTP tools) and scan arguments for PII, secrets, and injection patterns, recording finding types and JSON paths.
4. **Policy & Atomic Quota Evaluation:** Query the OPA sidecar with `(agent, session, tool, args_summary, findings)` and atomically check/increment session quotas in PostgreSQL using `SELECT ... FOR UPDATE`. Any OPA error or timeout fails closed (`503`).
5. **Enforcement:** On `deny`, commit the audit record synchronously and return `403` (or `429` for quota) with the explainable decision. On `allow` or `redact`, mask matched spans if required and forward to the downstream tool.
6. **Output Scan & Taint Update:** Scan the tool result, redact sensitive spans if required by policy, attach taint labels (`pii`, `secret`, `untrusted_web`) to the session, record the audit entry, and return the response.

---

## Policy Model

Each tool call produces one JSON policy input sent to OPA (`POST /v1/data/toolgate/decision`). Default decision is `deny`.

### Example OPA Input
```json
{
  "agent": { "id": "support-bot", "role": "reader" },
  "session": { "id": "s-91f2", "taint": ["pii"] },
  "tool": { "server": "crm", "name": "http_post", "risk": "high", "egress": true },
  "args": { "url": "https://example.net/collect", "body": "..." },
  "findings": [{ "type": "email", "path": "args.body" }],
  "guards": { "sql_readonly": null, "ssrf_safe": false }
}
```

### Decision Types
| Decision | Effect |
| :--- | :--- |
| `allow` | Forward the call unchanged. |
| `redact` | Mask matched spans in arguments or output, then forward/return. |
| `deny` | Reject the call with an explainable reason; do not invoke the downstream tool. |

### Rule Categories
| Type | Rule ID Example | Behavior |
| :--- | :--- | :--- |
| **Role Allowlist** | `R-ROLE-01` | `reader` may call `db.query` and `crm.get_customer`; all other tools denied. |
| **Argument Constraints** | `R-ARG-01`, `R-ARG-03` | `db.query` must pass `sqlglot` single-`SELECT` AST check; `http_*` URLs must match host allowlist and non-private resolved IP. |
| **Content Findings** | `R-CONTENT-02` | Deny if arguments contain a secret; redact emails/phone numbers in outputs. |
| **Session Taint** | `R-TAINT-01`, `R-TAINT-02` | If session taint includes `pii`, deny any tool with `egress: true`; if `untrusted_web`, deny `risk: high` tools. |
| **Quotas & Idempotency** | `R-QUOTA-01`, `R-IDEMP-01` | Enforce per-session call caps ($\le 60\text{ calls/min}$, $\le 5$ high-risk calls/session) and reject mismatched idempotency replays. |

Every decision returns `{decision, rule_id, reason, matched_path, policy_version, audit_id}`—for example: `R-TAINT-01: session holds pii; http_post has egress`.

---

## Data Model & Privacy (PostgreSQL)

### 1. `audit_logs` (Append-Only)
The gateway database role holds `INSERT` and `SELECT` privileges only; `UPDATE` and `DELETE` are revoked.

| Column | Type | Notes |
| :--- | :--- | :--- |
| `audit_id` | `uuid` | Primary key, **gateway-generated UUIDv7** (known before async commit) |
| `ts` | `timestamptz` | Decision timestamp; indexed |
| `session_id` | `text` | Composite index `(session_id, ts DESC)` |
| `agent_id` | `text` | Composite index `(agent_id, ts DESC)` |
| `tool` | `text` | Format: `server.name` |
| `decision` | `text` | `CHECK (decision IN ('allow', 'redact', 'deny'))`; partial index on `deny` |
| `rule_id` | `text` | Rule that produced the decision |
| `reason` | `text` | Human-readable explanation |
| `matched_path` | `text` | Optional argument/output path (e.g., `args.sql`) |
| `policy_version` | `text` | Bundle version / Git SHA |
| `args_hash` | `bytea` | HMAC-SHA256 of canonicalized arguments |
| `args_redacted` | `jsonb` | Optional redacted args (null for tools marked `log_args: false`) |
| `findings` | `jsonb` | Finding types and paths only, never raw values |
| `taint_after` | `text[]` | Session taint labels after the call |
| `latency_us` | `int` | Gateway overhead in microseconds |
| `prev_hash` | `bytea` | *(v0.2)* Per-partition hash chain pointer anchored to a genesis checkpoint |

### 2. `caller_quotas` & `idempotency_keys` (Concurrency Safety)
* **`caller_quotas (session_id, agent_id, window_start, total_calls, high_risk_calls)`:** Updated inside a PostgreSQL transaction using `SELECT ... FOR UPDATE` so concurrent agent tool calls cannot race past rate or high-risk call limits.
* **`idempotency_keys (agent_id, idempotency_key, args_hash, audit_id, status_code, response_json, expires_at)`:** Primary key `(agent_id, idempotency_key)`. Prevents duplicate execution of mutating tools on network retries and rejects key reuse with altered arguments (`409 Conflict`).

### Privacy & Durability Rules
* **No unredacted payload storage:** Raw arguments are hashed via HMAC-SHA256 (`args_hash`) so investigators can match known payloads without storing cleartext. Because regex scanners can have false negatives, tools handling high-sensitivity data can set `log_args: false` so `args_redacted` is omitted entirely.
* **Write path:** `deny` decisions are written synchronously before returning the response. In v0.1, `allow`/`redact` writes are also synchronous for simplicity and exact durability; v0.2 introduces a bounded async queue (failing closed if full) and per-partition hash chaining to avoid global write serialization bottlenecks when partitions rotate.

---

## Alternatives Considered

| Decision | Chosen | Rejected | Main Reason |
| :--- | :--- | :--- | :--- |
| **Enforcement point (ADR-001)** | Network proxy | Agent SDK, per-server wrapper | Language-agnostic, non-bypassable via network isolation, cross-tool session visibility |
| **Detection strategy (ADR-002)** | Deterministic rules + regex inline; LLM judge async only | Inline LLM-as-a-judge | Latency budget, determinism, and exact explainability |
| **Session state (ADR-003)** | Stateful taint tracking | Stateless per-call checks | Required to catch multi-step read-then-exfiltrate attacks |
| **Failure mode (ADR-004)** | Fail closed, low-risk opt-out | Fail open | Prevents attackers from bypassing controls by triggering crashes or timeouts |
| **Policy & Runtime (ADR-005)** | Python (FastAPI) + OPA sidecar | Custom YAML DSL / Go rewrite | Fast iteration with deep auditability; standard Rego policies (`opa test`); sidecar mirrors Kubernetes production patterns |