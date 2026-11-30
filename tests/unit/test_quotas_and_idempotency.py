"""Unit and concurrency tests for quotas (R-QUOTA-01) and Idempotency-Key (R-IDEMP-01)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import httpx
import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from mock_tools.app import create_mock_tools_app
from toolgate.api import GatewayComponents, create_app
from toolgate.audit import compute_args_hash
from toolgate.auth import AgentKeyRecord, AgentPrincipal, hash_api_key, validate_session_id
from toolgate.config import GatewaySettings
from toolgate.exceptions import (
    AuthenticationError,
    FailClosedError,
    IdempotencyConflictError,
    SessionBindingViolationError,
)
from toolgate.policy import PolicyInput
from toolgate.proxy import HttpMethod, HttpToolForwarder, RiskLevel, ToolDefinition
from toolgate.schemas import Decision, DecisionType
from toolgate.state import (
    InMemoryIdempotencyStore,
    InMemoryQuotaStore,
    PostgresIdempotencyStore,
    PostgresQuotaStore,
)

pytestmark = pytest.mark.unit

WRITER_KEY = "tg_quota_writer_key"
GATEWAY_SECRET = "dev-gateway-to-tool-secret"  # noqa: S105


class _AllowAllEvaluator:
    async def evaluate(self, policy_input: PolicyInput, *, audit_id: str) -> Decision:
        return Decision(
            decision=DecisionType.ALLOW,
            rule_id="R-ROLE-01",
            reason=f"allowed '{policy_input.tool.qualified_name}'",
            policy_version="v0.1.0-test",
            audit_id=audit_id,
        )

    async def check_ready(self) -> bool:
        return True


class _SimpleAuth:
    async def authenticate(self, raw_key: str | None) -> AgentPrincipal:
        if raw_key != WRITER_KEY:
            raise AuthenticationError("Invalid key")
        return AgentPrincipal(agent_id="ops-bot", role="writer")


class _SimpleSession:
    def __init__(self) -> None:
        self._owners: dict[str, str] = {}

    async def bind_or_verify(self, session_id: str | None, agent_id: str) -> str:
        cleaned = validate_session_id(session_id)
        owner = self._owners.setdefault(cleaned, agent_id)
        if owner != agent_id:
            raise SessionBindingViolationError(session_id=cleaned, agent_id=agent_id)
        return cleaned


class _SimpleToolStore:
    def __init__(self, tools: list[ToolDefinition]) -> None:
        self._by_key = {(t.server, t.name): t for t in tools}

    async def get_tool(self, server: str, tool_name: str) -> ToolDefinition | None:
        return self._by_key.get((server, tool_name))


async def test_parallel_high_risk_calls_cannot_race_past_session_quota_cap() -> None:
    downstream_executions = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal downstream_executions
        downstream_executions += 1
        return httpx.Response(200, json={"refunded": True})

    tools = [
        ToolDefinition(
            server="billing",
            name="refund",
            upstream_url="http://mock-tools/billing/refund",
            method=HttpMethod.POST,
            risk=RiskLevel.HIGH,
            egress=False,
        )
    ]
    settings = GatewaySettings(downstream_gateway_credential=GATEWAY_SECRET)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as downstream_client:
        components = GatewayComponents(
            settings=settings,
            authenticator=_SimpleAuth(),
            session_bindings=_SimpleSession(),
            tool_store=_SimpleToolStore(tools),
            policy_evaluator=_AllowAllEvaluator(),
            forwarder=HttpToolForwarder(
                gateway_credential=GATEWAY_SECRET,
                client=downstream_client,
            ),
            quota_store=InMemoryQuotaStore(max_calls_per_minute=60, max_high_risk_calls=5),
            idempotency_store=InMemoryIdempotencyStore(),
        )
        app = create_app(settings=settings, components=components)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://toolgate",
        ) as client:
            responses = await asyncio.gather(
                *(
                    client.post(
                        "/v1/tools/billing/refund/invoke",
                        headers={"X-ToolGate-Key": WRITER_KEY, "X-Session-Id": "s-race"},
                        json={"args": {"order_id": f"ord-{i}", "amount_cents": 100}},
                    )
                    for i in range(25)
                )
            )

    codes = [r.status_code for r in responses]
    assert codes.count(200) == 5
    assert codes.count(429) == 20
    assert downstream_executions == 5


async def test_idempotency_key_replays_identical_args_without_reexecuting_and_409s_on_tamper() -> (
    None
):
    downstream_executions = 0
    mock_app = create_mock_tools_app()

    orig_transport = httpx.ASGITransport(app=mock_app)

    class _CountingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal downstream_executions
            downstream_executions += 1
            return await orig_transport.handle_async_request(request)

    tools = [
        ToolDefinition(
            server="billing",
            name="refund",
            upstream_url="http://mock-tools/billing/refund",
            method=HttpMethod.POST,
            risk=RiskLevel.HIGH,
            egress=False,
        )
    ]
    settings = GatewaySettings(downstream_gateway_credential=GATEWAY_SECRET)
    async with httpx.AsyncClient(
        transport=_CountingTransport(),
        base_url="http://mock-tools",
    ) as downstream_client:
        components = GatewayComponents(
            settings=settings,
            authenticator=_SimpleAuth(),
            session_bindings=_SimpleSession(),
            tool_store=_SimpleToolStore(tools),
            policy_evaluator=_AllowAllEvaluator(),
            forwarder=HttpToolForwarder(
                gateway_credential=GATEWAY_SECRET,
                client=downstream_client,
            ),
        )
        app = create_app(settings=settings, components=components)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://toolgate",
        ) as client:
            headers = {
                "X-ToolGate-Key": WRITER_KEY,
                "X-Session-Id": "s-idem",
                "Idempotency-Key": "idem-abc-1",
            }
            first = await client.post(
                "/v1/tools/billing/refund/invoke",
                headers=headers,
                json={"args": {"order_id": "ord-1", "amount_cents": 500}},
            )
            second = await client.post(
                "/v1/tools/billing/refund/invoke",
                headers=headers,
                json={
                    "args": {"amount_cents": 500, "order_id": "ord-1"}
                },  # reordered keys, same canonical hash!
            )
            tampered = await client.post(
                "/v1/tools/billing/refund/invoke",
                headers=headers,
                json={"args": {"order_id": "ord-1", "amount_cents": 99999}},
            )

    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["decision"]["audit_id"] == second.json()["decision"]["audit_id"]
    assert downstream_executions == 1
    assert tampered.status_code == 409
    assert tampered.json()["error"] == "idempotency_conflict"


async def test_postgres_quota_and_idempotency_adapters() -> None:
    quota_row = {
        "window_start": datetime.now(UTC) - timedelta(seconds=10),
        "total_calls": 4,
        "high_risk_calls": 5,
    }
    stored_idem: dict[tuple[str, str], dict[str, Any]] = {}

    class _FakeRes:
        def __init__(self, row: dict[str, Any] | None = None) -> None:
            self._row = row

        def mappings(self) -> _FakeRes:
            return self

        def first(self) -> dict[str, Any] | None:
            return self._row

    class _FakeConn:
        async def execute(self, stmt: Any, params: dict[str, Any]) -> _FakeRes:
            sql = str(stmt)
            if "FOR UPDATE" in sql:
                return _FakeRes(quota_row)
            if "SELECT args_hash" in sql:
                return _FakeRes(stored_idem.get((params["agent_id"], params["idempotency_key"])))
            if "INSERT INTO idempotency_keys" in sql:
                stored_idem[(params["agent_id"], params["idempotency_key"])] = params
            return _FakeRes()

    class _FakeEngine:
        @asynccontextmanager
        async def connect(self) -> AsyncIterator[_FakeConn]:
            yield _FakeConn()

        @asynccontextmanager
        async def begin(self) -> AsyncIterator[_FakeConn]:
            yield _FakeConn()

    engine = cast(AsyncEngine, _FakeEngine())
    q_store = PostgresQuotaStore(engine, max_calls_per_minute=60, max_high_risk_calls=5)
    denied = await q_store.check_and_increment(
        session_id="s-1",
        agent_id="ops-bot",
        is_high_risk=True,
    )
    assert denied.allowed is False
    allowed_low = await q_store.check_and_increment(
        session_id="s-1",
        agent_id="ops-bot",
        is_high_risk=False,
    )
    assert allowed_low.allowed is True

    i_store = PostgresIdempotencyStore(engine)
    hmac_key = "test-hmac"
    h1 = compute_args_hash({"a": 1}, secret=hmac_key)
    h2 = compute_args_hash({"a": 2}, secret=hmac_key)
    assert (
        await i_store.check_or_replay(agent_id="ops-bot", idempotency_key="k1", args_hash=h1)
        is None
    )
    await i_store.save_response(
        agent_id="ops-bot",
        idempotency_key="k1",
        args_hash=h1,
        audit_id="01950000-0000-7000-8000-000000000055",
        status_code=200,
        response_body={"ok": True},
    )
    hit = await i_store.check_or_replay(agent_id="ops-bot", idempotency_key="k1", args_hash=h1)
    assert hit is not None and hit.status_code == 200
    with pytest.raises(IdempotencyConflictError):
        await i_store.check_or_replay(agent_id="ops-bot", idempotency_key="k1", args_hash=h2)

    class _BrokenConn:
        async def execute(self, _stmt: Any, _params: dict[str, Any]) -> _FakeRes:
            raise OperationalError("SELECT", {}, Exception("down"))

    class _BrokenEngine:
        @asynccontextmanager
        async def connect(self) -> AsyncIterator[_BrokenConn]:
            yield _BrokenConn()

        @asynccontextmanager
        async def begin(self) -> AsyncIterator[_BrokenConn]:
            yield _BrokenConn()

    with pytest.raises(FailClosedError):
        await PostgresQuotaStore(cast(AsyncEngine, _BrokenEngine())).check_and_increment(
            session_id="s-1",
            agent_id="ops-bot",
            is_high_risk=False,
        )
    _ = AgentKeyRecord(agent_id="x", role="r", key_sha256=hash_api_key("k"))
