-- Least-privilege database roles (DESIGN.md §Data Model, Threat T9)
--   toolgate_writer  : Gateway runtime role (append-only on audit_logs; no UPDATE/DELETE)
--   toolgate_auditor : Read-only forensic investigator role (/v1/audit/*)

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'toolgate_writer') THEN
        CREATE ROLE toolgate_writer LOGIN PASSWORD 'change-me-writer';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'toolgate_auditor') THEN
        CREATE ROLE toolgate_auditor LOGIN PASSWORD 'change-me-auditor';
    END IF;
END
$$;

GRANT CONNECT ON DATABASE toolgate TO toolgate_writer, toolgate_auditor;
GRANT USAGE ON SCHEMA public TO toolgate_writer, toolgate_auditor;

-- Metadata tables: read-only for gateway runtime
GRANT SELECT ON agent_api_keys, registered_tools, role_permissions TO toolgate_writer;

-- Mutable session, quota, and idempotency state
GRANT SELECT, INSERT, UPDATE ON agent_sessions, caller_quotas TO toolgate_writer;
GRANT SELECT, INSERT, UPDATE, DELETE ON idempotency_keys TO toolgate_writer;

-- Audit log: strictly append-only (INSERT + SELECT only; UPDATE/DELETE explicitly revoked)
REVOKE ALL ON audit_logs FROM PUBLIC, toolgate_writer, toolgate_auditor;
GRANT SELECT, INSERT ON audit_logs TO toolgate_writer;
GRANT SELECT ON audit_logs TO toolgate_auditor;
