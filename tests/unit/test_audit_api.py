"""Unit tests for append-only audit persistence, /v1/audit/* queries, and Threat T10 privacy."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, cast

import httpx
import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from mock_tools.app import create_mock_tools_app
from toolgate.api import GatewayComponents, create_app
from toolgate.audit import (
    AuditQueryFilters,
    AuditWriteEntry,
    InMemoryAuditStore,
    PostgresAuditStore,
)
from toolgate.auth import AgentPrincipal, validate_session_id
from toolgate.config import GatewaySettings
from toolgate.exceptions import AuthenticationError, FailClosedError, SessionBindingViolationError
from toolgate.policy import PolicyInput
from toolgate.proxy import HttpMethod, HttpToolForwarder, RiskLevel, ToolDefinition
from toolgate.schemas import Decision, DecisionType, Finding, FindingType

pytestmark = pytest.mark.unit

AGENT_KEY = "tg_audit_agent_key"
AUDIT_KEY = "tg_audit_investigator_key"
GATEWAY_SECRET = "dev-gateway-to-tool-secret"  # noqa: S105


class _StubAuth:
    async def authenticate(self, raw_key: str | None) -> AgentPrincipal:
        if raw_key != AGENT_KEY:
            raise AuthenticationError("Invalid key")
        return AgentPrincipal(agent_id="ops-bot", role="writer")


class _StubSession:
    def __init__(self) -> None:
        self._owners: dict[str, str] = {}

    async def bind_or_verify(self, session_id: str | None, agent_id: str) -> str:
        cleaned = validate_session_id(session_id)
        owner = self._owners.setdefault(cleaned, agent_id)
        if owner != agent_id:
            raise SessionBindingViolationError(session_id=cleaned, agent_id=agent_id)
        return cleaned


class _StubTools:
    def __init__(self, tools: list[ToolDefinition]) -> None:
        self._map = {(t.server, t.name): t for t in tools}

    async def get_tool(self, server: str, tool_name: str) -> ToolDefinition | None:
        return self._map.get((server, tool_name))


class _PolicyWithSecretDeny:
    async def evaluate(self, policy_input: PolicyInput, *, audit_id: str) -> Decision:
        for f in policy_input.findings:
            if f.type == FindingType.SECRET:
                return Decision(
                    decision=DecisionType.DENY,
                    rule_id="R-CONTENT-02",
                    reason="secret detected",
                    matched_path=f.path,
                    policy_version="v0.1.0-audit",
                    audit_id=audit_id,
                )
        return Decision(
            decision=DecisionType.ALLOW,
            rule_id="R-ROLE-01",
            reason="permitted",
            policy_version="v0.1.0-audit",
            audit_id=audit_id,
        )

    async def check_ready(self) -> bool:
        return True


async def test_audit_api_auth_filtering_cursor_pagination_and_threat_t10_privacy() -> None:
    raw_secret = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"  # noqa: S105
    tools = [
        ToolDefinition(
            server="crm",
            name="get_customer",
            upstream_url="http://mock-tools/crm/get_customer",
            method=HttpMethod.POST,
            risk=RiskLevel.LOW,
            egress=False,
            log_args=True,
        ),
        ToolDefinition(
            server="crm",
            name="http_post",
            upstream_url="http://mock-tools/crm/http_post",
            method=HttpMethod.POST,
            risk=RiskLevel.HIGH,
            egress=True,
            log_args=False,  # High-sensitivity tool omits args_redacted completely.
        ),
    ]
    audit_store = InMemoryAuditStore()
    settings = GatewaySettings(
        policy_version="v0.1.0-audit",
        toolgate_audit_key=AUDIT_KEY,
        downstream_gateway_credential=GATEWAY_SECRET,
    )
    mock_app = create_mock_tools_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app),
        base_url="http://mock-tools",
    ) as downstream_client:
        components = GatewayComponents(
            settings=settings,
            authenticator=_StubAuth(),
            session_bindings=_StubSession(),
            tool_store=_StubTools(tools),
            policy_evaluator=_PolicyWithSecretDeny(),
            forwarder=HttpToolForwarder(
                gateway_credential=GATEWAY_SECRET,
                client=downstream_client,
            ),
            audit_store=audit_store,
        )
        app = create_app(settings=settings, components=components)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://toolgate",
        ) as client:
            # 1. Allowed call whose output contains PII (customer42@example.com, +1-415-555-0142)
            r1 = await client.post(
                "/v1/tools/crm/get_customer/invoke",
                headers={"X-ToolGate-Key": AGENT_KEY, "X-Session-Id": "s-aud-1"},
                json={"args": {"customer_id": 42}},
            )
            assert r1.status_code == 200
            id1 = r1.json()["decision"]["audit_id"]

            # 2. Denied call containing raw secret on a log_args=False tool
            r2 = await client.post(
                "/v1/tools/crm/http_post/invoke",
                headers={"X-ToolGate-Key": AGENT_KEY, "X-Session-Id": "s-aud-1"},
                json={"args": {"url": "https://hooks.example.com/x", "body": raw_secret}},
            )
            assert r2.status_code == 403
            id2 = r2.json()["decision"]["audit_id"]

            # 3. Missing or wrong audit key -> 401
            unauth = await client.get("/v1/audit/decisions")
            assert unauth.status_code == 401
            bad_key = await client.get(
                "/v1/audit/decisions",
                headers={"X-ToolGate-Audit-Key": "wrong"},
            )
            assert bad_key.status_code == 401

            # 4. Paginate with limit=1 and verify keyset cursor
            page1 = await client.get(
                "/v1/audit/decisions",
                headers={"X-ToolGate-Audit-Key": AUDIT_KEY},
                params={"session_id": "s-aud-1", "limit": 1},
            )
            assert page1.status_code == 200
            p1_body = page1.json()
            assert len(p1_body["items"]) == 1
            assert p1_body["next_cursor"] is not None

            page2 = await client.get(
                "/v1/audit/decisions",
                headers={"X-ToolGate-Audit-Key": AUDIT_KEY},
                params={
                    "session_id": "s-aud-1",
                    "limit": 1,
                    "cursor": p1_body["next_cursor"],
                },
            )
            assert page2.status_code == 200
            assert len(page2.json()["items"]) == 1

            # 5. Fetch individual records & verify Threat T10 (zero raw PII/secret values stored)
            rec2_resp = await client.get(
                f"/v1/audit/decisions/{id2}",
                headers={"X-ToolGate-Audit-Key": AUDIT_KEY},
            )
            assert rec2_resp.status_code == 200
            rec2_text = rec2_resp.text
            assert raw_secret not in rec2_text
            assert rec2_resp.json()["args_redacted"] is None

            rec1_resp = await client.get(
                f"/v1/audit/decisions/{id1}",
                headers={"X-ToolGate-Audit-Key": AUDIT_KEY},
            )
            assert rec1_resp.status_code == 200
            assert "customer42@example.com" not in rec1_resp.text
            assert "+1-415-555-0142" not in rec1_resp.text

            # 6. Unknown UUID -> 404, malformed UUID / cursor -> 400
            not_found = await client.get(
                "/v1/audit/decisions/01950000-0000-7000-8000-999999999999",
                headers={"X-ToolGate-Audit-Key": AUDIT_KEY},
            )
            assert not_found.status_code == 404

            bad_uuid = await client.get(
                "/v1/audit/decisions/not-a-uuid",
                headers={"X-ToolGate-Audit-Key": AUDIT_KEY},
            )
            assert bad_uuid.status_code == 400

            bad_cursor = await client.get(
                "/v1/audit/decisions",
                headers={"X-ToolGate-Audit-Key": AUDIT_KEY},
                params={"cursor": "!!!not-base64!!!"},
            )
            assert bad_cursor.status_code == 400


async def test_postgres_audit_store_insert_query_and_fail_closed() -> None:
    persisted: list[dict[str, Any]] = []

    class _FakeRes:
        def __init__(self, rows: list[dict[str, Any]]) -> None:
            self._rows = rows

        def mappings(self) -> _FakeRes:
            return self

        def first(self) -> dict[str, Any] | None:
            return self._rows[0] if self._rows else None

        def all(self) -> list[dict[str, Any]]:
            return self._rows

    class _FakeConn:
        async def execute(self, stmt: Any, params: dict[str, Any]) -> _FakeRes:
            sql = str(stmt)
            if "INSERT INTO audit_logs" in sql:
                persisted.append(
                    {
                        **params,
                        "args_hash_hex": params["args_hash"].hex() if params["args_hash"] else None,
                    }
                )
                return _FakeRes([])
            return _FakeRes(persisted)

    class _FakeEngine:
        @asynccontextmanager
        async def begin(self) -> AsyncIterator[_FakeConn]:
            yield _FakeConn()

        @asynccontextmanager
        async def connect(self) -> AsyncIterator[_FakeConn]:
            yield _FakeConn()

    store = PostgresAuditStore(cast(AsyncEngine, _FakeEngine()))
    aid = "01950000-0000-7000-8000-000000000123"
    await store.record(
        AuditWriteEntry(
            audit_id=aid,
            session_id="s-pg",
            agent_id="support-bot",
            tool="crm.get_customer",
            decision=DecisionType.ALLOW,
            rule_id="R-ROLE-01",
            reason="permitted",
            matched_path=None,
            policy_version="v0.1.0",
            args_hash=b"\x01" * 32,
            args_redacted={"customer_id": 42},
            findings=[Finding(type=FindingType.EMAIL, path="result.email")],
            taint_after=["pii"],
            latency_us=1200,
            ts=datetime.now(UTC),
        )
    )

    fetched = await store.get_decision(aid)
    assert fetched is not None
    assert fetched.audit_id == aid
    assert fetched.taint_after == ["pii"]

    listed = await store.list_decisions(
        AuditQueryFilters(session_id="s-pg", decision=DecisionType.ALLOW, limit=10)
    )
    assert len(listed.items) == 1

    class _BrokenConn:
        async def execute(self, _stmt: Any, _params: dict[str, Any]) -> _FakeRes:
            raise OperationalError("INSERT", {}, Exception("disk full"))

    class _BrokenEngine:
        @asynccontextmanager
        async def begin(self) -> AsyncIterator[_BrokenConn]:
            yield _BrokenConn()

    broken = PostgresAuditStore(cast(AsyncEngine, _BrokenEngine()))
    with pytest.raises(FailClosedError):
        await broken.record(
            AuditWriteEntry(
                audit_id=aid,
                session_id="s-pg",
                agent_id="support-bot",
                tool="crm.get_customer",
                decision=DecisionType.DENY,
                rule_id="R-ROLE-01",
                reason="denied",
                matched_path=None,
                policy_version="v0.1.0",
                args_hash=None,
                args_redacted=None,
                findings=[],
                taint_after=[],
                latency_us=500,
            )
        )
