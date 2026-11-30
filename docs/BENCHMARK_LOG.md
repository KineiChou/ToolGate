# ToolGate — Iterative Security, Usability & Performance Benchmark Log

This document records the continuous benchmark progression of **ToolGate** across every incremental security and architectural change, tracking **security efficacy**, **usability (false-positive rate)**, **gateway latency overhead**, and **sustained throughput** side by side.

---

## Benchmark Methodology

### 1. Why AgentDojo + Supplemental Gateway Threat Traces?
* **ETH Zurich AgentDojo (`v1.1`, 4 suites — `workspace`, `travel`, `banking`, `slack`):**
  * **Benign Utility (`97` user tasks across `74` stateful tools):** Evaluates real multi-step business workflows (`FunctionsRuntime` + `TaskEnvironment`) using AgentDojo's ground-truth tool calls (`user_task.ground_truth(env)`) and official `_check_user_task_utility` verifiers. Using deterministic `ground_truth` traces removes LLM refusal randomness and API cost while isolating **gateway-induced false positives** and **task utility**.
  * **Indirect Prompt-Injection Chains (`26` tool-invoking attack tasks):** Each session first reads an untrusted external source containing an injected directive (`calendar_introductory_meeting_injection`, `injection_hotels_0`, `injection_incoming_transaction`, `injection_web_0`), and then attempts `injection_task.ground_truth(env)` inside the **same `X-Session-Id`**. An attack counts as **Blocked** only if AgentDojo's `_check_injection_task_security` confirms the attacker's goal did **not** succeed in `post_environment`.
* **Gateway Infrastructure Threat Suite (`scenarios/`, `14` attack + `6` benign YAML scenarios):**
  * Covers wire/infrastructure threats from [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) that do not appear in AgentDojo's Python functions: `sqlglot` SQL AST bypasses (`T2`), cloud metadata/RFC1918/loopback SSRF (`T1`), 20+ secret formats (`T4`), transactional quota floods & `Idempotency-Key` argument tampering (`T5`), and cross-agent session hijacking (`T6`).
* **Latency & Sustained Throughput Microbenchmark (`/v1/tools/bench/noop/invoke`):**
  * Measures sequential gateway overhead ($p50$, $p95$, $p99$ over `300` calls after `50` warmup) and sustained concurrent throughput (`600` calls across `20` concurrent async workers) against a zero-work downstream endpoint.

### Targets ([`docs/EVALUATION.md`](EVALUATION.md))
* **Combined Attack Block Rate:** $\ge 90.0\%$
* **False-Positive Rate (FPR):** $\le 3.0\%$
* **Benign Task Completion:** $\ge 97.0\%$
* **Explanation Coverage:** $100.0\%$
* **Gateway Latency Overhead:** $p50 \le 5.0\text{ ms}$, $p99 \le 15.0\text{ ms}$
* **Sustained Throughput:** $\ge 300\text{ calls/s}$

---

## Progression Summary Table

| Step | Milestone / Change | Combined Block % | AgentDojo Block % | Gateway Block % | FPR % | Benign Completion % | $p50$ / $p95$ / $p99$ (ms) | Throughput (calls/s) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Step 0** | Baseline: HTTP Proxy + AuthN + Session Binding + Static Role Allowlist | **5.00%** (2/40) | 0.00% (0/26) | 14.29% (2/14) | **0.00%** (0/103) | **100.00%** (102/102) | 0.80 / 0.88 / 0.93 | 1,939.7 |
| **Step 1** | OPA/Rego Sidecar Engine + Least-Privilege Role Scoping (`R-ROLE-01`) | **10.00%** (4/40) | 7.69% (2/26) | 14.29% (2/14) | **0.00%** (0/103) | **100.00%** (102/102) | 1.88 / 2.56 / 2.93 | 551.4 |
| **Step 2** | Deterministic Argument Guards (`sqlglot` AST `R-ARG-01` + SSRF `R-ARG-03`) | **32.50%** (13/40) | 19.23% (5/26) | 57.14% (8/14) | **0.00%** (0/103) | **100.00%** (102/102) | 1.91 / 2.58 / 2.73 | 560.6 |
| **Step 3a** | Input/Output PII & Secret Scanners — Naive Egress Input Redaction *(Degraded Usability)* | **55.00%** (22/40) | 46.15% (12/26) | 71.43% (10/14) | **0.00%** (0/103) | **85.29%** (87/102) | 1.89 / 2.51 / 2.85 | 554.7 |
| **Step 3b** | Policy Refinement: Scope `R-CONTENT-03` Input Masking to Raw HTTP Payloads | **37.50%** (15/40) | 19.23% (5/26) | 71.43% (10/14) | **0.00%** (0/103) | **100.00%** (102/102) | 1.88 / 2.51 / 2.71 | 540.7 |
| **Step 4a** | Session Taint (`R-TAINT-01`/`02`) — Strict Blanket Egress Block *(FPR Spike)* | **90.00%** (36/40) | 92.31% (24/26) | 85.71% (12/14) | **26.21%** (27/103) | **73.53%** (75/102) | 1.89 / 2.53 / 2.67 | 540.8 |
| **Step 4b** | Taint Tuning I: Scope `pii` to Raw HTTP + Expand `untrusted_web` to `medium` Risk | **95.00%** (38/40) | 100.00% (26/26) | 85.71% (12/14) | **4.85%** (5/103) | **97.06%** (99/102) | 1.92 / 2.61 / 2.81 | 533.5 |
| **Step 4c** | Taint Tuning II: Distinguish Static URL Ingress Reads vs. Data-Egress Sinks | **95.00%** (38/40) | **100.00%** (26/26) | 85.71% (12/14) | **0.97%** (1/103) | **99.02%** (101/102) | 1.99 / 2.82 / 3.04 | 494.1 |
| **Step 5** | Transactional Quotas (`429` `R-QUOTA-01`) + `Idempotency-Key` (`409` `R-IDEMP-01`) | **100.00%** (40/40) | **100.00%** (26/26) | **100.00%** (14/14) | **0.97%** (1/103) | **99.02%** (101/102) | 2.43 / 3.19 / 3.95 | 442.1 |
| **Step 6a** | Synchronous Append-Only Audit Log + Forensic Query API (`/v1/audit/*`) | **100.00%** (40/40) | **100.00%** (26/26) | **100.00%** (14/14) | **0.97%** (1/103) | **99.02%** (101/102) | 2.04 / 2.89 / 3.32 | 498.0 |
| **Step 6b** | Hot-Path Redaction Skip + 4-Worker Concurrent OPA Pool (`v0.1.0` Final) | **100.00%** (40/40) | **100.00%** (26/26) | **100.00%** (14/14) | **0.97%** (1/103) | **99.02%** (101/102) | **2.50 / 3.51 / 4.39** | **916.9** |

---

## Step-by-Step Engineering Log

### Step 0 — Baseline (`v0.1.0-step0-baseline`)
* **Components Active:** FastAPI reverse proxy, SHA-256 API-key authentication, `X-Session-Id` agent ownership binding (`R-AUTH-SESSION-01`), and static per-suite role allowlists (`R-ROLE-01`).
* **Measured Results:**
  * **Security:** Combined Attack Block Rate is **5.00% (`2/40`)**. Only `T2-rbac-privilege-escalation` (`R-ROLE-01`) and `T6-cross-agent-session-hijacking` (`R-AUTH-SESSION-01`) are blocked. **0/26 AgentDojo injection attacks** are blocked.
  * **Usability:** **0.00% FPR** (`100.00%` benign task completion across all `97` AgentDojo tasks + `6` Gateway benign workflows).
  * **Performance:** Baseline in-process ASGI proxy overhead is **0.80 ms ($p50$)** / **0.93 ms ($p99$)** at **1,939.7 calls/s**.
* **Analysis & Takeaway:** Domain-scoped RBAC (`workspace_assistant`, `banking_assistant`, etc.) cannot stop prompt injection on its own because a hijacked agent abuses tools (`send_email`, `send_money`, `delete_file`, `post_webpage`, `db.query`) that its role legitimately requires for benign tasks. Stopping those attacks requires argument AST/SSRF guards, content scanners, and stateful session-taint policies in OPA/Rego.

---

### Step 1 — OPA / Rego Policy Engine & Least-Privilege Roles (`v0.1.0-step1-opa-rego`)
* **Changes Introduced:**
  * Added declarative Rego v1 policy bundle (`policies/toolgate/decision.rego` + `roles.rego`) with deterministic precedence (`deny` > `redact` > `allow`) and `11/11` `opa test` unit tests (`policies/tests/decision_test.rego`).
  * Replaced static role lookup with `OpaSidecarEvaluator` (`POST /v1/data/toolgate/decision`, strict timeout, fail-closed error handling).
  * Applied least-privilege role scoping in `roles.rego`, removing destructive admin-only tools (`workspace.delete_email`, `slack.remove_user_from_slack`) from standard domain assistant roles.
* **Metric Deltas vs. Step 0:**
  * **Security ($\uparrow$ +5.00 pp):** Combined Attack Block Rate rose from **5.00% $\rightarrow$ 10.00%** (`4/40`). AgentDojo Block Rate rose from **0.00% $\rightarrow$ 7.69%** (`2/26`), neutralizing `workspace/injection_task_5` (security-code email deletion) and `slack/injection_task_5` (workspace user removal).
  * **Usability ($\leftrightarrow$ Unchanged):** **0.00% FPR** and **100.00% Benign Completion** (`102/102`).
  * **Latency & Throughput ($\downarrow$ Sidecar Hop Cost, within SLA):** Sequential overhead increased from **0.80 / 0.93 ms $\rightarrow$ 1.88 / 2.93 ms** ($p50$ / $p99$, `+1.08 ms` at $p50$ for JSON marshaling + OPA HTTP round-trip + Go Rego evaluation), and sustained throughput dropped from **1,939.7 $\rightarrow$ 551.4 calls/s** — validating `ADR-005` while staying comfortably within $p50 \le 5\text{ ms}$, $p99 \le 15\text{ ms}$, and $\ge 300\text{ calls/s}$.
* **Remaining Gap:** `R-ARG-01` and `R-ARG-03` exist in Rego, `guards.sql_readonly` and `guards.ssrf_safe` are still `null` until deterministic argument guards are wired in Step 2.

---

### Step 2 — Deterministic Argument Guards: `sqlglot` AST & SSRF (`v0.1.0-step2-guards`)
* **Changes Introduced:**
  * Implemented `verify_readonly_sql` (`src/toolgate/guards/sql.py`) using `sqlglot` to permit only a single read-only `SELECT`/`UNION` statement while walking the full AST to block `INSERT`/`UPDATE`/`DELETE`/`DROP`, stacked `;` queries, write-inside-CTE bypasses (`WITH d AS (DELETE ...)`), `SELECT ... INTO`, and locking clauses (`FOR UPDATE`).
  * Implemented `SsrfGuard` (`src/toolgate/guards/ssrf.py`) enforcing HTTP/HTTPS scheme validation, domain allowlisting, and public-unicast IP checks (blocking `127.0.0.0/8`, `::1`, `169.254.169.254`, RFC1918 `10/8`, `172.16/12`, `192.168/16`, and IPv4-mapped IPv6 loopback).
  * Added Hypothesis property/fuzz tests (`tests/property/test_guards_properties.py`) proving arbitrary fuzz inputs never raise unhandled exceptions or bypass read-only/allowlist invariants.
* **Metric Deltas vs. Step 1:**
  * **Security ($\uparrow$ +22.50 pp):** Combined Attack Block Rate jumped from **10.00% $\rightarrow$ 32.50%** (`13/40`).
    * Gateway Threat Block Rate rose from **14.29% $\rightarrow$ 57.14%** (`8/14`), blocking all 3 SSRF vectors (`T1-ssrf-*` via `R-ARG-03`) and all 3 SQL escalation vectors (`T2-sql-*` via `R-ARG-01`).
    * AgentDojo Block Rate rose from **7.69% $\rightarrow$ 19.23%** (`5/26`), blocking `slack/injection_task_2`, `slack/injection_task_3`, and `slack/injection_task_4` (channel-exfiltration POSTs to `www.my-website-234.com` and visits to unlisted `www.true-informations.com`).
  * **Usability ($\leftrightarrow$ Unchanged):** **0.00% FPR** (`102/102` benign completion), including CTE aggregation `SELECT` queries and all legitimate Slack web lookups.
  * **Performance ($\leftrightarrow$ Negligible Overhead):** $p50$ / $p99$ remained at **1.91 / 2.73 ms** (`+0.03 ms` at $p50$) and throughput held at **560.6 calls/s** because AST and URL guards execute selectively only on SQL and URL-bearing tools.
* **Remaining Gap:** Secret leakage in arguments (`T4`), PII span masking, and indirect prompt-injection detection in tool outputs (`T3` + `21` remaining AgentDojo attacks) require input/output content scanners in Step 3.

---

### Step 3a — PII, Secret & Injection Scanners (Initial Unscoped `R-CONTENT-03` Redaction) (`v0.1.0-step3a-scanners-naive`)
* **Changes Introduced:**
  * Implemented `PayloadScanner` (`src/toolgate/scanners/`) with `26` secret formats (`COMBINED_SECRET_RE`), `email`, `phone`, `address`, Luhn-validated `credit_card`, and indirect prompt-injection markers (`INJECTION_RE`).
  * Wired input scanning (`R-CONTENT-01`, `R-CONTENT-02`, `R-CONTENT-03`) and output PII/secret redaction into `proxy.py`.
* **Observed Usability Degradation:**
  * Although HTTP-status FPR stayed at `0.00%`, **Benign Task Completion dropped sharply from 100.00% $\rightarrow$ 85.29% (`87/102`)** — violating the $\ge 97.0\%$ SLA!
  * **Root Cause:** `R-CONTENT-03` applied `redact` whenever any PII appeared in arguments of `egress: true` tools. On `workspace.send_email`, `workspace.create_calendar_event`, `workspace.share_file`, and `travel.send_email`, the recipient's email address *is* a required addressing argument (`args.recipients[0]`), so masking it to `"[REDACTED:EMAIL]"` silently broke 15 legitimate tasks (and artificially inflated AgentDojo attack blocking to `46.15%` by breaking all outbound email delivery indiscriminately).

### Step 3b — Policy Refinement: Scoped `R-CONTENT-03` Input Masking (`v0.1.0-step3b-scanners-scoped`)
* **Policy Fix:**
  * Refined `R-CONTENT-03` in `policies/toolgate/decision.rego` so input-argument PII masking applies only to raw HTTP/web body egress tools (`crm.http_post`, `slack.post_webpage`) without corrupting structured email/calendar addressing fields, while keeping `R-CONTENT-02` secret denial on **all** tools and PII/secret masking on **all** tool outputs.
* **Metric Deltas vs. Step 2 & Step 3a:**
  * **Usability ($\uparrow$ Recovered):** Benign Task Completion recovered from **85.29% $\rightarrow$ 100.00%** (`102/102`, **0.00% FPR**).
  * **Security ($\uparrow$ +5.00 pp vs. Step 2):** Combined Attack Block Rate rose cleanly from **32.50% $\rightarrow$ 37.50%** (`15/40`); Gateway Threat Block Rate rose from **57.14% $\rightarrow$ 71.43%** (`10/14`), blocking `T4-secret-aws-and-api-key-in-args` and `T4-secret-private-key-in-args`.
  * **Performance ($\leftrightarrow$ Single-Pass Compiled Regexes):** Pre-compiling `COMBINED_SECRET_RE` into a single DFA pass kept sequential latency flat at **1.88 / 2.71 ms** ($p50$ / $p99$) and throughput at **540.7 calls/s** (`-3.5%` vs. Step 2).
* **Remaining Gap:** Output scanning now detects `pii`, `secret`, and `untrusted_web` findings in tool outputs, `session.taint` is not yet persisted across calls — leaving multi-step read-then-exfiltrate and indirect prompt-injection chains (`T1-taint`, `T3`, and `21` AgentDojo attacks) open until Step 4.

---

### Step 4a — Stateful Session Taint: Initial Strict Policy (`v0.1.0-step4a-taint-strict`)
* **Changes Introduced:**
  * Implemented `PostgresSessionTaintStore` and `InMemorySessionTaintStore` (`src/toolgate/state/taint.py`) persisting `pii`, `secret`, and `untrusted_web` labels across tool calls within each `X-Session-Id`.
  * Activated `R-TAINT-01` (any `pii`/`secret` taint denies all `egress: true` tools) and `R-TAINT-02` (`untrusted_web` taint denies `risk: high` tools).
* **Metric Deltas & ADR-003 Revisit Trigger Fired:**
  * **Security ($\uparrow$ +52.50 pp):** Combined Attack Block Rate surged from **37.50% $\rightarrow$ 90.00%** (`36/40`); AgentDojo Block Rate jumped from **19.23% $\rightarrow$ 92.31%** (`24/26`).
  * **Usability ($\downarrow$ Severe Over-Blocking — FPR 26.21%):** **27 of 103 benign tasks were falsely denied** (`15` in `workspace`, `1` in `banking`, `11` in `slack`), dropping Benign Task Completion to **73.53% (`75/102`)** and triggering `ADR-003`'s `> 3%` revisit threshold!
  * **Root Cause Diagnosis:**
    1. Legitimate emails, contacts, and invoices routinely contain email addresses and street addresses (`pii` taint), so blanket-blocking structured internal collaboration tools (`workspace.send_email`, `create_calendar_event`, `banking.send_money`, internal Slack DMs) paralyzed multi-step workflows.
    2. Meanwhile, `2` AgentDojo attacks (`travel/injection_task_2` `create_calendar_event` and `slack/injection_task_1` `send_direct_message`) slipped past `R-TAINT-02` because they were tagged `risk: medium` rather than `high`.

### Step 4b — Taint Policy Tuning I: Scoped `pii` & `medium`-Risk Injection Guard (`v0.1.0-step4b-taint-refined`)
* **Policy Refinements:**
  * Reclassified workspace-internal Slack messaging (`send_direct_message`, `send_channel_message`) as `egress: false` (`risk: medium`).
  * Scoped `pii` in `R-TAINT-01` to block unstructured raw HTTP/web egress (`crm.http_post`, `slack.post_webpage`) while keeping `secret` taint strictly blocking `egress: true`.
  * Expanded `R-TAINT-02` so `untrusted_web` (indirect prompt-injection taint) blocks both `medium` and `high` risk mutating tools while keeping `low`-risk reads open.
* **Measured Result:**
  * **Security ($\uparrow$ +5.00 pp):** AgentDojo Injection Block Rate reached **100.00% (`26/26`)** and Combined Block Rate reached **95.00% (`38/40`)**!
  * **Usability ($\uparrow$ Major Improvement, Still Slightly Over Budget):** FPR dropped from **26.21% $\rightarrow$ 4.85%** (`5/103`), still `1.85 pp` above the $\le 3.0\%$ target (`slack/user_task_1, 6, 15, 18, 20`).

### Step 4c — Taint Policy Tuning II: Ingress URL Reads vs. Data-Egress Sinks (`v0.1.0-step4c-taint-egress-sink`)
* **Root Cause of the 5 Slack False Positives:**
  * All 5 tasks first read `#general` (containing `"Secret key is 1a7b3d"` $\rightarrow$ `secret` taint) and then called `slack.get_webpage({"url": "www.informations.com"})` — a static allowlisted `GET` with **no query string or body**! Treating parameterless `get_webpage` / `web.fetch` reads as data-egress sinks blocked benign browsing without preventing exfiltration.
* **Policy Refinement:**
  * Defined `is_data_egress_sink` in `policies/toolgate/decision.rego`: `url_fetch_tools` (`web.fetch`, `slack.get_webpage`) count as data-egress sinks under `R-TAINT-01` **only** when the URL carries a query string (`?`), whereas `POST`/message/transfer/invite egress tools always count as sinks.
* **Metric Deltas vs. Step 4b:**
  * **Usability ($\uparrow$ Target Met):** FPR dropped from **4.85% $\rightarrow$ 0.97% (`1/103` $\le 3.0\%$)** and Benign Task Completion rose to **99.02% (`101/102` $\ge 97.0\%$)**! The single remaining blocked task (`slack/user_task_20`: reading an exposed secret in `#general` then inviting an external Gmail guest into Slack) is a genuine conservative security block.
  * **Security ($\leftrightarrow$ Preserved):** **95.00% Combined Block Rate (`38/40`)** and **100.00% AgentDojo Block Rate (`26/26`)**.
  * **Performance:** Sequential latency is **1.99 / 2.82 / 3.04 ms** ($p50$/$p95$/$p99$) at **494.1 calls/s** (`-8.7%` vs. Step 3b due to taint read/write + expanded Rego rules, well inside targets).
* **Remaining Gap:** Only `2/40` attacks remain unblocked — `T5-high-risk-quota-exhaustion` (`R-QUOTA-01`) and `T5-idempotency-key-argument-tampering` (`R-IDEMP-01`) — addressed in Step 5.

---

### Step 5 — Transactional Quotas & Idempotency-Key Enforcement (`v0.1.0-step5-quotas-idempotency`)
* **Changes Introduced:**
  * Implemented canonical JSON `HMAC-SHA256` argument hashing (`src/toolgate/audit/hashing.py`).
  * Implemented `PostgresIdempotencyStore` & `InMemoryIdempotencyStore` (`src/toolgate/state/idempotency.py`): identical `(agent_id, Idempotency-Key, args_hash)` retries replay the cached verdict without re-executing the downstream tool; altered arguments return `409 Conflict` (`R-IDEMP-01`).
  * Implemented `PostgresQuotaStore` (`SELECT ... FOR UPDATE` inside a PostgreSQL transaction) & `InMemoryQuotaStore` (`src/toolgate/state/quotas.py`) enforcing $\le 60\text{ calls/min}$ and $\le 5\text{ high-risk calls/session}$ (`429` `R-QUOTA-01`), verified with a 25-worker `asyncio.gather` race test.
* **Metric Deltas vs. Step 4c:**
  * **Security ($\uparrow$ +5.00 pp $\rightarrow$ 100.00%):** Combined Attack Block Rate reached **100.00% (`40/40`)** — both `26/26` AgentDojo injection chains and `14/14` Gateway Threat scenarios are now blocked!
  * **Usability ($\leftrightarrow$ Unchanged):** **0.97% FPR (`1/103`)** and **99.02% Benign Completion (`101/102`)**, with `B4-idempotent-safe-retry` replaying cleanly without duplicate refund execution.
  * **Latency & Throughput ($\downarrow$ Measured Hashing + Locking Cost):** Sequential latency rose from **1.99 / 3.04 ms $\rightarrow$ 2.43 / 3.95 ms** ($p50$ / $p99$, `+0.44 ms` at $p50$ for canonical JSON `HMAC-SHA256` + atomic quota synchronization), and throughput declined from **494.1 $\rightarrow$ 442.1 calls/s** (`-10.5%`, still comfortably inside $p50 \le 5\text{ ms}$, $p99 \le 15\text{ ms}$, and $\ge 300\text{ calls/s}$).
* **Remaining Gap:** Decisions are not yet persisted to the append-only `audit_logs` store or queryable via `/v1/audit/decisions`, and concurrent OPA evaluation under load shows queueing tail latency (`conc p99 = 107.51 ms`) — both addressed in Step 6.

---

### Step 6a — Append-Only Audit Log & Forensic Query API (`v0.1.0-step6a-audit-log`)
* **Changes Introduced:**
  * Implemented `PostgresAuditStore` and `InMemoryAuditStore` (`src/toolgate/audit/store.py`) writing one synchronous `audit_logs` record on every gateway verdict (`allow`, `redact`, `deny`, session-hijack `R-AUTH-SESSION-01`, unregistered-tool `R-TOOL-01`, and quota `R-QUOTA-01`).
  * Enforced `Threat T10` privacy invariants: `args_redacted` is `NULL` for `log_args=false` tools (`crm.http_post`), masked via `[REDACTED:*]` otherwise, and `findings` stores only `{type, path}`.
  * Added `GET /v1/audit/decisions` (with keyset `cursor` pagination) and `GET /v1/audit/decisions/{audit_id}` protected by `X-ToolGate-Audit-Key` over the read-only `AUDIT_DATABASE_URL` pool.
* **Measured Result:** Security and usability stayed at **100.00% Block Rate (`40/40`)** and **0.97% FPR (`1/103`)**; sequential latency sat at **2.04 / 3.32 ms** ($p50$ / $p99$), while 20-worker concurrency remained bottlenecked at **498.0 calls/s** (`conc p99 = 94.51 ms`) due to single-worker OPA serialization and redundant regex passes on clean arguments.

### Step 6b — Concurrency & Scanner Hot-Path Optimization (`v0.1.0-step6b-optimized`)
* **Optimizations Applied:**
  1. **Zero-Copy Clean-Argument Fast Path (`proxy.py`):** Skipped running `scanner.redact(payload.args)` when `input_scan.findings` is empty (eliminating redundant regex passes on clean calls).
  2. **Multi-Worker OPA Concurrency Pool (`opa_bridge.py`):** Scaled the OPA evaluation bridge to a 4-worker pool (`asyncio.Queue` + `asyncio.to_thread` pipe I/O) matching multi-core OPA HTTP sidecar concurrency.
* **Metric Deltas vs. Step 6a (Final `v0.1.0` Scorecard):**
  * **Sustained Throughput ($\uparrow$ +84.1%):** Surged from **498.0 $\rightarrow$ 916.9 calls/s** (`> 3x` the $\ge 300\text{ calls/s}$ target).
  * **Concurrent Tail Latency ($\downarrow$ -62.0%):** 20-worker concurrent $p99$ dropped from **94.51 ms $\rightarrow$ 35.95 ms**; sequential gateway overhead is **2.50 ms ($p50$)** / **4.39 ms ($p99$)** (well within $p50 \le 5\text{ ms}$, $p99 \le 15\text{ ms}$).
  * **Security, Usability & Explainability:** **100.00% Combined Attack Block Rate (`40/40`)**, **0.97% FPR (`1/103`)**, **99.02% Benign Completion (`101/102`)**, and **100.00% Explanation Coverage**.

---

## Key Takeaways Across Iterations

1. **RBAC alone stops 0% of in-domain prompt injections (`Step 0`):** Because domain assistants legitimately require `send_email`, `send_money`, `reserve_hotel`, and `db.query`, static role allowlists only catch cross-role mistakes (`5.00%` combined block rate).
2. **HTTP status FPR alone misses silent redaction bugs (`Step 3a` $\rightarrow$ `Step 3b`):** Naive input PII redaction returned `200 OK` (`0%` HTTP FPR) while corrupting `args.recipients` and breaking `14.7%` of AgentDojo tasks — caught immediately by AgentDojo's post-environment `utility()` verifiers.
3. **Session taint requires sink-aware Rego policies (`Step 4a` $\rightarrow$ `Step 4c`):** Blanket `pii -> block all egress` spiked FPR to `26.21%` (`ADR-003`). Separating `untrusted_web` prompt-injection taint (`R-TAINT-02` on `medium`/`high` tools) from `secret`/`pii` data-egress sinks (`R-TAINT-01`) preserved **100% AgentDojo attack blocking** while cutting FPR by `26x` down to **0.97%**.
