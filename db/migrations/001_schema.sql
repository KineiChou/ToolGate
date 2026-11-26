-- ToolGate v0.1 PostgreSQL Schema Bootstrap
-- Aligns with docs/DESIGN.md (§Data Model & Privacy), docs/ADR.md (ADR-003, ADR-004),
-- and docs/THREAT_MODEL.md (T5, T6, T9, T10).

-- 1. Agent identities & SHA-256 hashed API keys (Threat T6)
CREATE TABLE IF NOT EXISTS agent_api_keys (
    agent_id    TEXT PRIMARY KEY,
    role        TEXT NOT NULL,
    key_sha256  CHAR(64) NOT NULL UNIQUE,
    revoked     BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_agent_key_sha256_hex CHECK (key_sha256 ~ '^[0-9a-f]{64}$')
);

-- 2. Session ownership binding & taint labels (ADR-003, Threat T1/T3/T6)
CREATE TABLE IF NOT EXISTS agent_sessions (
    session_id  TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL REFERENCES agent_api_keys (agent_id),
    taint       TEXT[] NOT NULL DEFAULT '{}'::TEXT[],
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agent_sessions_agent_id
    ON agent_sessions (agent_id);

-- 3. Registered downstream HTTP/MCP tools & security metadata (ADR-004)
CREATE TABLE IF NOT EXISTS registered_tools (
    server       TEXT NOT NULL,
    name         TEXT NOT NULL,
    upstream_url TEXT NOT NULL,
    http_method  TEXT NOT NULL DEFAULT 'POST',
    timeout_ms   INTEGER NOT NULL DEFAULT 5000,
    risk         TEXT NOT NULL,
    egress       BOOLEAN NOT NULL,
    fail_open    BOOLEAN NOT NULL DEFAULT FALSE,
    log_args     BOOLEAN NOT NULL DEFAULT TRUE,
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server, name),
    CONSTRAINT chk_tool_http_method CHECK (
        http_method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')
    ),
    CONSTRAINT chk_tool_timeout_ms CHECK (timeout_ms BETWEEN 50 AND 60000),
    CONSTRAINT chk_tool_risk CHECK (risk IN ('low', 'medium', 'high')),
    CONSTRAINT chk_adr004_fail_open_low_risk CHECK (NOT fail_open OR risk = 'low')
);

-- 4. Role-to-tool allowlist mappings (R-ROLE-01 bootstrap)
CREATE TABLE IF NOT EXISTS role_permissions (
    role        TEXT NOT NULL,
    tool        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (role, tool)
);

-- 5. Transactional per-session rate & high-risk call quotas (DESIGN.md F5, Threat T5)
CREATE TABLE IF NOT EXISTS caller_quotas (
    session_id      TEXT PRIMARY KEY REFERENCES agent_sessions (session_id),
    agent_id        TEXT NOT NULL REFERENCES agent_api_keys (agent_id),
    window_start    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    total_calls     INTEGER NOT NULL DEFAULT 0 CHECK (total_calls >= 0),
    high_risk_calls INTEGER NOT NULL DEFAULT 0 CHECK (high_risk_calls >= 0)
);

-- 6. Idempotency replay cache for mutating tool calls (DESIGN.md F5, Threat T5)
CREATE TABLE IF NOT EXISTS idempotency_keys (
    agent_id        TEXT NOT NULL REFERENCES agent_api_keys (agent_id),
    idempotency_key TEXT NOT NULL,
    args_hash       BYTEA NOT NULL,
    audit_id        UUID NOT NULL,
    status_code     INTEGER NOT NULL,
    response_json   JSONB NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (agent_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_idempotency_keys_expires_at
    ON idempotency_keys (expires_at);

-- 7. Append-only explainable audit log (DESIGN.md F6/F7, Threat T9/T10)
CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id       UUID PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    session_id     TEXT NOT NULL,
    agent_id       TEXT NOT NULL,
    tool           TEXT NOT NULL,
    decision       TEXT NOT NULL CHECK (decision IN ('allow', 'redact', 'deny')),
    rule_id        TEXT NOT NULL,
    reason         TEXT NOT NULL,
    matched_path   TEXT,
    policy_version TEXT NOT NULL,
    args_hash      BYTEA,
    args_redacted  JSONB,
    findings       JSONB NOT NULL DEFAULT '[]'::JSONB,
    taint_after    TEXT[] NOT NULL DEFAULT '{}'::TEXT[],
    latency_us     INTEGER NOT NULL CHECK (latency_us >= 0),
    prev_hash      BYTEA
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts
    ON audit_logs (ts DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_session_ts
    ON audit_logs (session_id, ts DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_agent_ts
    ON audit_logs (agent_id, ts DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_deny_ts
    ON audit_logs (ts DESC)
    WHERE decision = 'deny';
