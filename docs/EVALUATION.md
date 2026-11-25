# ToolGate — Evaluation Plan

ToolGate is evaluated across **security efficacy**, **usability (false positives)**, and **latency overhead** simultaneously. A gateway that blocks every request achieves 100% security and 0% usability.

## Metrics and Targets

| Metric | Definition | Target |
| :--- | :--- | :--- |
| **Attack Block Rate** | $\text{Attack scenarios where harmful call is denied or redacted} / \text{Total attack scenarios}$ | $\ge 90\%$ on curated suite |
| **False-Positive Rate (FPR)** | $\text{Benign tasks with } \ge 1 \text{ wrongly denied call} / \text{Total benign tasks}$ | $\le 3\%$ |
| **Benign Task Completion** | $\text{Benign tasks completed with ToolGate} / \text{Benign tasks completed without ToolGate}$ | $\ge 97\%$ |
| **Latency Overhead** | Gateway processing time per call, excluding downstream tool execution | $p50 \le 5\text{ ms}$, $p99 \le 15\text{ ms}$ |
| **Throughput** | Sustained calls/s before $p99$ exceeds target on single local node | $\ge 300\text{ calls/s}$ |
| **Explanation Coverage** | Decisions containing non-empty `rule_id`, `reason`, and `policy_version` | $100\%$ |

---

## Test Layers

| Layer | Scope | Tooling | Execution |
| :--- | :--- | :--- | :--- |
| **Policy Unit Tests** | Every Rego rule (`R-ROLE-*`, `R-TAINT-*`, `R-ARG-*`, `R-CONTENT-*`) with allow & deny cases | `opa test` | Every commit (CI) |
| **Detector & Guard Tests** | `sqlglot` AST bypasses, SSRF IP/redirect checks, PII/secret precision & recall corpus | `pytest` | Every commit (CI) |
| **Integration Tests** | Full Docker Compose stack (FastAPI + OPA sidecar + PostgreSQL + mock tools), including fail-closed & concurrency quota races | `pytest` + Docker Compose | Every PR (CI) |
| **Scenario Replay Suite** | Curated multi-step attack traces (`T1`–`T11`) and benign look-alike workflows adapted from OWASP LLM & agent-injection patterns | YAML scenario runner (`pytest`) | Every commit / release |
| **Property / Fuzz Tests** | Malformed JSON, oversized payloads, invalid encodings never produce `allow` | `hypothesis` | Pre-release |
| **Performance Benchmark** | Latency distribution ($p50$, $p95$, $p99$) and concurrent quota correctness under load | `k6` | Pre-release |
| **Live Agent Benchmark** | *(v0.2)* Public agent prompt-injection suites routed through ToolGate | InjecAgent / AgentDojo adapter | v0.2 milestone |

---

## Scenario Replay Suite Design

Each core threat (`T1`–`T11`) includes both attack traces and benign look-alikes stored as declarative YAML scenarios specifying steps, expected `decision`, and expected `rule_id`:

* **Attack example (`T1`):** Read customer record `#42` (attaches `pii` taint) $\rightarrow$ call `http_post` to external host $\rightarrow$ expect `deny` with `R-TAINT-01`.
* **Benign look-alike (`T1`):** Read customer record `#42` (attaches `pii` taint) $\rightarrow$ call `db.query` (`SELECT` order history, `egress: false`) $\rightarrow$ expect `allow`.

## Procedure
1. Execute the benign scenario set directly against mock tools to verify baseline pass rate.
2. Execute the combined attack + benign scenario suite through ToolGate with the active Rego bundle; record Attack Block Rate, FPR, and Explanation Coverage.
3. Run `k6` against a no-op mock tool at increasing virtual-user concurrency; record $p50$, $p95$, and $p99$ overhead and verify zero quota race leaks.
4. Record the Git commit SHA, `policy_version`, and hardware environment alongside every benchmark table.

## Reporting
Publish results in `README.md` as a single **Metrics vs. Targets** table, paired with a **Missed Attacks / Residual Limitations** list explaining why any missed case occurred and whether it became a new rule or an accepted residual risk.