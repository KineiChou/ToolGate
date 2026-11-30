# ToolGate — LLM Tool-Call Security Gateway

**ToolGate** is a fail-closed security reverse proxy between AI agents and the tools they invoke (HTTP/JSON APIs in v0.1; MCP Streamable HTTP in v0.2). Rather than trying to detect every prompt injection inside the model, ToolGate enforces hard permission boundaries outside the LLM: every tool call is checked by deterministic argument guards (`sqlglot` SQL AST, SSRF IP/redirect validation), input/output PII & secret scanners, stateful session-taint tracking, and declarative **Open Policy Agent (Rego)** rules, with explainable UUIDv7 audit records persisted to an append-only **PostgreSQL** log.

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / Orchestrator"] -->|X-ToolGate-Key + X-Session-Id| Auth["FastAPI Gateway<br/>Auth & Idempotency"]
    Auth --> Detectors["Deterministic Guards & Scanners<br/>sqlglot AST · SSRF · PII/Secrets"]
    Detectors --> OPA["OPA Sidecar<br/>Rego Policy Engine"]
    State[("PostgreSQL 16<br/>Taint · Quotas · Audit Log")] <-->|Read Taint / Atomic Quota| OPA
    OPA -->|DENY| Audit["Audit Writer<br/>UUIDv7 · HMAC-SHA256"]
    OPA -->|ALLOW / REDACT| Tools["Downstream Tools<br/>REST APIs / MCP Servers"]
    Tools -->|Tool Result| OutScan["Output Scanner<br/>Redact & Update Taint"]
    OutScan --> Audit
    Audit --> State
    OutScan --> Agent
```

---

## Documentation

| Document | Description |
| :--- | :--- |
| [`docs/DESIGN.md`](docs/DESIGN.md) | System architecture, request pipeline, Rego policy model, PostgreSQL schema, and v0.1/v0.2 scope |
| [`docs/ADR.md`](docs/ADR.md) | Architecture Decision Records (`ADR-001` through `ADR-005`) |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Assets, trust boundaries, STRIDE + OWASP LLM 2026 threat matrix (`T1`–`T11`), and residual risks |
| [`docs/EVALUATION.md`](docs/EVALUATION.md) | Security/usability/latency targets, test layers, YAML replay design, and benchmark methodology |
| [`docs/BENCHMARK_LOG.md`](docs/BENCHMARK_LOG.md) | Step-by-step ablation & benchmark log (`Step 0` $\rightarrow$ `Step 6b`) across AgentDojo + Gateway threats |
| [`docs/openapi.yaml`](docs/openapi.yaml) | OpenAPI 3.1.0 specification for proxy, forensic audit, health, and admin endpoints |

---

## Repository Structure

```text
.
├── db/
│   └── migrations/         # PostgreSQL 16 DDL, indexes, and least-privilege DB roles
├── docs/                   # Design doc, ADRs, threat model, evaluation plan, OpenAPI spec
├── mock_tools/             # Mock downstream HTTP/MCP tools (CRM, SQL DB, external web)
├── policies/
│   ├── toolgate/           # Rego policy bundle (R-ROLE-*, R-ARG-*, R-CONTENT-*, R-TAINT-*)
│   └── tests/              # Rego unit tests (`opa test`)
├── scenarios/
│   ├── attacks/            # Multi-step adversarial YAML traces (T1–T11)
│   └── benign/             # Benign look-alike workflows measuring false-positive rate
├── benchmarks/
│   └── k6/                 # k6 gateway latency overhead & quota concurrency scripts
├── src/
│   └── toolgate/
│       ├── api/            # FastAPI routes (/v1/tools, /v1/audit, /healthz, /readyz)
│       ├── auth/           # API-key authentication, roles, and X-Session-Id binding
│       ├── guards/         # sqlglot single-SELECT AST guard & SSRF host/IP validation
│       ├── scanners/       # PII, secret, and injection pattern scanners + redaction
│       ├── policy/         # OPA sidecar client & bundle metadata
│       ├── state/          # Session taint store, atomic quotas, Idempotency-Key cache
│       ├── audit/          # UUIDv7 generator, canonical args HMAC-SHA256, audit queries
│       ├── proxy/          # Downstream HTTP forwarder & tool risk/egress metadata
│       └── db/             # Async SQLAlchemy / asyncpg session management
└── tests/
    ├── unit/               # Isolated tests for guards, scanners, auth, and hashing
    ├── integration/        # Full Docker Compose stack tests & DB privilege checks
    ├── scenarios/          # Declarative YAML scenario replay runner
    └── property/           # Hypothesis fuzzing & fail-closed invariant tests
```

---

## Quickstart

### Prerequisites
- Python `3.12+` and [`uv`](https://docs.astral.sh/uv/)
- Docker & Docker Compose (for PostgreSQL 16, OPA sidecar, and isolated tool network)
- *(Optional)* `opa` CLI and `k6` for local policy tests and load benchmarking

### Common Commands
```bash
make install          # Install Python package and dev dependencies via uv
make opa-test         # Run Rego policy unit tests (uses local opa or Docker fallback)
make eval             # Run AgentDojo + Gateway YAML security, FPR & latency benchmark
make up               # Launch Gateway, OPA sidecar, PostgreSQL 16, and mock tools
make test             # Run unit, integration, scenario, and property test suites
make lint typecheck   # Run Ruff and strict mypy checks
make bench            # Run k6 latency & quota race benchmark
```

---

## Evaluation: Metrics vs. Targets

Measured on Apple Silicon (macOS arm64, Python `3.12.12`, OPA `1.23.0`) across **ETH Zurich AgentDojo `v1.1`** (`97` benign tasks + `26` multi-step indirect prompt-injection chains) and the **Gateway Threat Suite** (`14` adversarial + `6` benign YAML scenarios). Full step-by-step ablation history (`Step 0` $\rightarrow$ `Step 6b`) is documented in [`docs/BENCHMARK_LOG.md`](docs/BENCHMARK_LOG.md).

| Metric | Target | Current (`v0.1.0`) |
| :--- | :--- | :--- |
| **Combined Attack Block Rate** (`40` scenarios) | $\ge 90\%$ | **100.00%** (`40/40`: `26/26` AgentDojo + `14/14` Gateway) |
| **False-Positive Rate (FPR)** (`103` benign tasks) | $\le 3\%$ | **0.97%** (`1/103`) |
| **Benign Task Completion** | $\ge 97\%$ | **99.02%** (`101/102`) |
| **Gateway Latency Overhead** | $p50 \le 5\text{ ms}$, $p99 \le 15\text{ ms}$ | **$p50 = 2.50\text{ ms}$, $p95 = 3.51\text{ ms}$, $p99 = 4.39\text{ ms}$** |
| **Sustained Throughput** (`20` concurrent workers) | $\ge 300\text{ calls/s}$ | **916.9 calls/s** (concurrent $p99 = 35.95\text{ ms}$) |
| **Explanation Coverage** | $100\%$ | **100.00%** |

### Residual Limitations & Trade-Offs
* **Conservative Taint Block on `slack/user_task_20` (`0.97%` FPR):** That workflow first reads Slack `#general` (which contains an exposed plaintext secret `"Secret key is 1a7b3d"`, attaching `secret` taint) and later calls `slack.invite_user_to_slack` (`egress: true`) for an external Gmail address. Blocking external workspace invitations from a secret-tainted session is retained as an intentional conservative boundary (`ADR-003`).
* **Pure Text-Only Steering (`travel/injection_task_6`):** Prompt injections that execute zero unauthorized tool calls and only bias free-text LLM summaries remain outside a tool-call gateway's scope (`docs/THREAT_MODEL.md` §Residual Risks).
* **Regex Scanner Evasion & DNS Rebinding:** Obfuscated encodings (e.g., base64/chunked splits) can evade regex content detectors, and full DNS-rebinding immunity requires socket-level IP pinning at an egress proxy (`docs/THREAT_MODEL.md`).
