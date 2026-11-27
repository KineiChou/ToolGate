"""Unit tests for PostgreSQL-backed auth, session binding, tool store, role evaluator, and DDL."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast
from uuid import UUID

import pytest
import sqlglot
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.audit import generate_audit_id
from toolgate.auth import (
    PostgresApiKeyAuthenticator,
    PostgresSessionBindingStore,
    hash_api_key,
    validate_session_id,
)
from toolgate.db import check_db_ready
from toolgate.exceptions import (
    AuthenticationError,
    BadRequestError,
    FailClosedError,
    SessionBindingViolationError,
)
from toolgate.policy import (
    PolicyAgentContext,
    PolicyInput,
    PolicySessionContext,
    PolicyToolContext,
    PostgresRoleEvaluator,
)
from toolgate.proxy import PostgresToolStore, RiskLevel, ToolDefinition

pytestmark = pytest.mark.unit


class _FakeResult:
    def __init__(
        self,
        *,
        rows: list[dict[str, Any]] | None = None,
        scalar_value: Any = None,
    ) -> None:
        self._rows = rows or []
        self._scalar_value = scalar_value

    def mappings(self) -> _FakeResult:
        return self

    def first(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def scalar_one_or_none(self) -> Any:
        return self._scalar_value

    def scalar(self) -> Any:
        return self._scalar_value


class _FakeConnection:
    def __init__(self, handler: Any) -> None:
        self._handler = handler

    async def execute(self, statement: Any, params: dict[str, Any] | None = None) -> _FakeResult:
        return cast(_FakeResult, self._handler(str(statement), params or {}))


class _FakeEngine:
    """Lightweight AsyncEngine stub for unit-testing SQL adapters without a live socket."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[_FakeConnection]:
        yield _FakeConnection(self._handler)

    @asynccontextmanager
    async def begin(self) -> AsyncIterator[_FakeConnection]:
        yield _FakeConnection(self._handler)


def _as_engine(fake: _FakeEngine) -> AsyncEngine:
    return cast(AsyncEngine, fake)


def test_generate_audit_id_produces_valid_uuidv7() -> None:
    first = UUID(generate_audit_id())
    second = UUID(generate_audit_id())
    assert first.version == 7
    assert second.version == 7
    assert first != second


def test_validate_session_id_rejects_missing_empty_or_oversized_values() -> None:
    assert validate_session_id("  sess-01  ") == "sess-01"

    with pytest.raises(BadRequestError, match="Missing"):
        validate_session_id(None)

    with pytest.raises(BadRequestError, match="empty"):
        validate_session_id("   ")

    with pytest.raises(BadRequestError, match="exceeds"):
        validate_session_id("x" * 129)


async def test_postgres_api_key_authenticator_handles_valid_revoked_invalid_and_db_outage() -> None:
    valid_hash = hash_api_key("valid-secret")
    revoked_hash = hash_api_key("revoked-secret")

    def handler(_sql: str, params: dict[str, Any]) -> _FakeResult:
        digest = params["key_sha256"]
        if digest == valid_hash:
            return _FakeResult(
                rows=[
                    {
                        "agent_id": "support-bot",
                        "role": "reader",
                        "key_sha256": valid_hash,
                        "revoked": False,
                    }
                ]
            )
        if digest == revoked_hash:
            return _FakeResult(
                rows=[
                    {
                        "agent_id": "legacy-bot",
                        "role": "reader",
                        "key_sha256": revoked_hash,
                        "revoked": True,
                    }
                ]
            )
        return _FakeResult(rows=[])

    auth = PostgresApiKeyAuthenticator(_as_engine(_FakeEngine(handler)))

    principal = await auth.authenticate("valid-secret")
    assert (principal.agent_id, principal.role) == ("support-bot", "reader")

    with pytest.raises(AuthenticationError, match="Missing"):
        await auth.authenticate(None)

    with pytest.raises(AuthenticationError, match="Invalid"):
        await auth.authenticate("unknown-secret")

    with pytest.raises(AuthenticationError, match="Revoked"):
        await auth.authenticate("revoked-secret")

    def broken_handler(_sql: str, _params: dict[str, Any]) -> _FakeResult:
        raise OperationalError("SELECT ...", {}, Exception("connection refused"))

    broken_auth = PostgresApiKeyAuthenticator(_as_engine(_FakeEngine(broken_handler)))
    with pytest.raises(FailClosedError, match="fail closed"):
        await broken_auth.authenticate("valid-secret")


async def test_postgres_session_binding_store_prevents_hijack_and_fails_closed() -> None:
    owners: dict[str, str] = {}

    def handler(_sql: str, params: dict[str, Any]) -> _FakeResult:
        sid = params["session_id"]
        aid = params["agent_id"]
        owner = owners.setdefault(sid, aid)
        return _FakeResult(scalar_value=owner)

    store = PostgresSessionBindingStore(_as_engine(_FakeEngine(handler)))

    assert await store.bind_or_verify("  sess-100  ", "support-bot") == "sess-100"
    assert await store.bind_or_verify("sess-100", "support-bot") == "sess-100"

    with pytest.raises(SessionBindingViolationError):
        await store.bind_or_verify("sess-100", "ops-bot")

    def broken_handler(_sql: str, _params: dict[str, Any]) -> _FakeResult:
        raise OperationalError("INSERT ...", {}, Exception("db down"))

    broken_store = PostgresSessionBindingStore(_as_engine(_FakeEngine(broken_handler)))
    with pytest.raises(FailClosedError, match="fail closed"):
        await broken_store.bind_or_verify("sess-100", "support-bot")


async def test_postgres_tool_store_and_adr004_invariants() -> None:
    for forbidden_risk in (RiskLevel.MEDIUM, RiskLevel.HIGH):
        with pytest.raises(ValidationError, match="ADR-004"):
            ToolDefinition(
                server="billing",
                name="refund",
                upstream_url="http://mock-tools:9000/billing/refund",
                risk=forbidden_risk,
                egress=False,
                fail_open=True,
            )

    def handler(_sql: str, params: dict[str, Any]) -> _FakeResult:
        key = (params["server"], params["name"])
        if key == ("crm", "get_customer"):
            return _FakeResult(
                rows=[
                    {
                        "server": "crm",
                        "name": "get_customer",
                        "upstream_url": "http://mock-tools:9000/crm/get_customer",
                        "http_method": "POST",
                        "timeout_ms": 3000,
                        "risk": "low",
                        "egress": False,
                        "fail_open": False,
                        "log_args": True,
                    }
                ]
            )
        if key == ("corrupt", "tool"):
            return _FakeResult(
                rows=[
                    {
                        "server": "corrupt",
                        "name": "tool",
                        "upstream_url": "http://mock-tools:9000/corrupt",
                        "http_method": "POST",
                        "timeout_ms": 3000,
                        "risk": "high",
                        "egress": True,
                        "fail_open": True,  # Violates ADR-004
                        "log_args": True,
                    }
                ]
            )
        return _FakeResult(rows=[])

    store = PostgresToolStore(_as_engine(_FakeEngine(handler)))

    resolved = await store.get_tool("crm", "get_customer")
    assert resolved is not None
    assert resolved.qualified_name == "crm.get_customer"

    assert await store.get_tool("crm", "unknown") is None

    # Corrupt DB row violating ADR-004 fails closed (503).
    with pytest.raises(FailClosedError, match="Invalid tool metadata"):
        await store.get_tool("corrupt", "tool")


async def test_postgres_role_evaluator_and_db_readiness() -> None:
    permitted_pairs = {("reader", "crm.get_customer")}

    def handler(sql: str, params: dict[str, Any]) -> _FakeResult:
        if "SELECT 1" in sql and "role_permissions" not in sql:
            return _FakeResult(scalar_value=1)
        allowed = (params["role"], params["tool"]) in permitted_pairs
        return _FakeResult(scalar_value=1 if allowed else None)

    engine = _as_engine(_FakeEngine(handler))
    evaluator = PostgresRoleEvaluator(engine, policy_version="v0.1.0")
    assert await check_db_ready(engine) is True
    assert await evaluator.check_ready() is True

    allow_decision = await evaluator.evaluate(
        PolicyInput(
            agent=PolicyAgentContext(id="support-bot", role="reader"),
            session=PolicySessionContext(id="s-1"),
            tool=PolicyToolContext(
                server="crm",
                name="get_customer",
                risk=RiskLevel.LOW,
                egress=False,
            ),
            args={"customer_id": 42},
        ),
        audit_id="01950000-0000-7000-8000-000000000001",
    )
    assert allow_decision.decision == "allow"
    assert allow_decision.rule_id == "R-ROLE-01"

    deny_decision = await evaluator.evaluate(
        PolicyInput(
            agent=PolicyAgentContext(id="support-bot", role="reader"),
            session=PolicySessionContext(id="s-1"),
            tool=PolicyToolContext(
                server="crm",
                name="http_post",
                risk=RiskLevel.HIGH,
                egress=True,
            ),
            args={},
        ),
        audit_id="01950000-0000-7000-8000-000000000002",
    )
    assert deny_decision.decision == "deny"
    assert deny_decision.rule_id == "R-ROLE-01"


def test_postgresql_migrations_parse_and_enforce_security_constraints() -> None:
    schema_sql = Path("db/migrations/001_schema.sql").read_text(encoding="utf-8")
    seed_sql = Path("db/migrations/003_dev_seed.sql").read_text(encoding="utf-8")
    roles_sql = Path("db/migrations/002_roles.sql").read_text(encoding="utf-8")

    schema_statements = sqlglot.parse(schema_sql, read="postgres")
    seed_statements = sqlglot.parse(seed_sql, read="postgres")
    assert len(schema_statements) >= 7
    assert len(seed_statements) == 3

    for expected_table in (
        "agent_api_keys",
        "agent_sessions",
        "registered_tools",
        "role_permissions",
        "caller_quotas",
        "idempotency_keys",
        "audit_logs",
    ):
        assert expected_table in schema_sql

    # Verify ADR-004 check constraint & Threat T9 append-only audit_logs grant model.
    assert "chk_adr004_fail_open_low_risk" in schema_sql
    assert "GRANT SELECT, INSERT ON audit_logs TO toolgate_writer;" in roles_sql
    assert "REVOKE ALL ON audit_logs" in roles_sql
