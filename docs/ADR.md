# ToolGate — Architecture Decision Records

Five architectural decisions shape ToolGate. Each record captures the context, evaluated options, chosen approach, trade-offs, and revisit triggers.

| ADR | Decision | Status |
| :--- | :--- | :--- |
| **ADR-001** | Enforce controls at a network reverse proxy | Accepted |
| **ADR-002** | Tiered detection: deterministic rules & regex inline, LLM judge async only | Accepted |
| **ADR-003** | Track per-session taint labels | Accepted |
| **ADR-004** | Fail closed by default with explicit low-risk opt-out | Accepted |
| **ADR-005** | Python (FastAPI) gateway with an OPA sidecar | Accepted |

---

## ADR-001: Enforce at a Network Proxy
* **Status:** Accepted
* **Context:** Controls must apply uniformly to agents written in any language and cannot be bypassed by prompt-injected agent code.
* **Options:**

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Network proxy** | Language-agnostic; non-bypassable via network isolation; global cross-tool session view | Adds one network hop and one service to operate |
| **Agent SDK library** | No extra network hop; lowest latency | Language-specific; agent code or runtime can bypass it |
| **Wrapper per tool server** | Simple per-tool deployment | Scattered policies; no cross-tool session taint visibility |

* **Decision:** Network reverse proxy.
* **Consequences:** Adds a measurable network hop (tracked via `k6`) in exchange for centralized policy enforcement, unified audit logging, and cross-tool taint tracking.
* **Revisit if:** Proxy overhead consistently exceeds the $p99$ latency budget.

---

## ADR-002: Tiered Detection
* **Status:** Accepted
* **Context:** Inline security checks must stay within a tight latency budget and produce deterministic, explainable verdicts.
* **Options:**

| Option | Latency | Explainable | Coverage |
| :--- | :--- | :--- | :--- |
| **Deterministic guards + regex** | $< 2\text{ ms}$ | Yes (exact rule & path) | Strong structural guarantees; regex layer can be evaded by novel encodings |
| **Small ML classifier** | $5\text{--}20\text{ ms}$ | Partial (confidence score) | Catches more phrasing variants; requires calibration and maintenance |
| **LLM-as-a-judge** | Hundreds of ms+ | Free-text; non-deterministic | Broad semantic coverage; costly and itself vulnerable to prompt injection |

* **Decision:** Deterministic guards (OPA policy, `sqlglot` AST, SSRF IP checks) and lightweight regex inline on every call; optional ML classifier behind a feature flag; LLM judge asynchronous only for offline session review.
* **Consequences:** Inline detection alone will not catch every novel obfuscation; deterministic policy and session taint carry the primary security guarantee.
* **Revisit if:** An inline classifier lifts attack block rate by $\ge 5$ percentage points while remaining within the $p99$ latency target.

---

## ADR-003: Track Session Taint
* **Status:** Accepted
* **Context:** High-impact data exfiltration (read sensitive data, then send it to an external endpoint) spans two tool calls that each appear legitimate in isolation.
* **Options:**

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Stateless per-call checks** | Simple; trivially horizontally scalable | Blind to multi-step read-then-exfiltrate chains |
| **Session taint labels** | Stops multi-step exfiltration with minimal state | Requires session store; long sessions can accumulate taint and over-block |

* **Decision:** Maintain per-session taint labels backed by PostgreSQL (with an interface allowing Redis in future multi-node deployments).
* **Consequences:** Long-lived sessions may require explicit per-tool exceptions or operator-controlled taint clearing to prevent false positives.
* **Revisit if:** Benign false-positive rate exceeds $3\%$ due to taint accumulation.

---

## ADR-004: Fail Closed by Default
* **Status:** Accepted
* **Context:** If a detector crashes, PostgreSQL becomes unreachable, or OPA times out, the gateway must still return a safe decision.
* **Options:**

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Fail open** | Agents stay available during gateway faults | Attackers can bypass all controls by crashing a parser or exhausting a dependency |
| **Fail closed** | Eliminates crash-to-bypass attacks | Gateway outage halts agent tool execution |
| **Fail closed + low-risk opt-out** | High-risk tools stay strictly protected; low-risk read tools can opt in to availability | Slightly more tool metadata configuration |

* **Decision:** Fail closed for every tool by default; allow an explicit `fail_open: true` override *only* for tools tagged `risk: low`.
* **Consequences:** Gateway health (`/healthz`, `/readyz`) directly impacts agent availability and requires monitoring.
* **Revisit if:** Never for `medium` or `high` risk tools.

---

## ADR-005: Python (FastAPI) Gateway with OPA Sidecar
* **Status:** Accepted
* **Context:** ToolGate needs rapid, auditable development, strong SQL AST parsing (`sqlglot`), and a standard declarative policy engine without inventing a custom DSL.
* **Options:**

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Python (FastAPI) + OPA sidecar** | Rich Python security/AST ecosystem (`sqlglot`, `pytest`, `hypothesis`); standard Rego policies testable with `opa test`; sidecar mirrors Kubernetes production architecture | Slight localhost HTTP hop to OPA; lower raw ceiling than compiled Go |
| **Python + custom YAML DSL** | Single process, zero sidecar hop | Must design, secure, and maintain a bespoke policy language |
| **Single Go binary + embedded OPA** | Lowest latency and single-binary distribution | Slower iteration for SQL AST/ML integrations; higher maintenance overhead for initial MVP |

* **Decision:** Python (FastAPI) gateway communicating with an OPA sidecar over localhost HTTP.
* **Consequences:** Keeps policy logic completely decoupled in standard Rego bundles while allowing fast, thorough security testing in Python.
* **Revisit if:** Localhost OPA HTTP round-trip or Python runtime overhead prevents meeting throughput/latency targets at scale.

---

## ADR Template
```markdown
# ADR-00N: <Decision Title>
* **Status:** Proposed | Accepted | Superseded by ADR-00M
* **Context:** Forces and constraints driving the decision
* **Options:** Comparison table of alternatives (Pros / Cons)
* **Decision:** Chosen approach
* **Consequences:** What we gain and what we give up
* **Revisit if:** Concrete signal that would trigger reconsideration