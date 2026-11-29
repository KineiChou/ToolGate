"""Unit tests for the FastAPI HTTP Tool Proxy and mock downstream tools."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any
from uuid import UUID

import httpx
import pytest

from mock_tools.app import create_mock_tools_app
from toolgate.api import GatewayComponents, create_app
from toolgate.auth import AgentKeyRecord, AgentPrincipal, hash_api_key, validate_session_id
from toolgate.config import GatewaySettings
from toolgate.exceptions import AuthenticationError, SessionBindingViolationError
from toolgate.policy import PolicyEvaluator, PolicyInput
from toolgate.proxy import (
    AGENT_ID_HEADER,
    AGENT_ROLE_HEADER,
    AUDIT_ID_HEADER,
    GATEWAY_TOKEN_HEADER,
    IDEMPOTENCY_KEY_HEADER,
    SESSION_ID_HEADER,
    HttpMethod,
    HttpToolForwarder,
    RiskLevel,
    ToolDefinition,
)
from toolgate.schemas import Decision, DecisionType

pytestmark = pytest.mark.unit

READER_KEY = "tg_test_reader_key"
WRITER_KEY = "tg_test_writer_key"
REVOKED_KEY = "tg_test_revoked_key"
GATEWAY_SECRET = "dev-gateway-to-tool-secret"  # noqa: S105


class _StubAuthenticator:
    def __init__(self, records: list[AgentKeyRecord]) -> None:
        self._by_hash = {rec.key_sha256: rec for rec in records}

    async def authenticate(self, raw_key: str | None) -> AgentPrincipal:
        if raw_key is None or not raw_key.strip():
            raise AuthenticationError("Missing X-ToolGate-Key header")
        record = self._by_hash.get(hash_api_key(raw_key))
        if record is None:
            raise AuthenticationError("Invalid X-ToolGate-Key")
        if record.revoked:
            raise AuthenticationError("Revoked X-ToolGate-Key")
        return AgentPrincipal(agent_id=record.agent_id, role=record.role)


class _StubSessionStore:
    def __init__(self) -> None:
        self._owners: dict[str, str] = {}

    async def bind_or_verify(self, session_id: str | None, agent_id: str) -> str:
        cleaned = validate_session_id(session_id)
        owner = self._owners.setdefault(cleaned, agent_id)
        if owner != agent_id:
            raise SessionBindingViolationError(session_id=cleaned, agent_id=agent_id)
        return cleaned


class _StubToolStore:
    def __init__(self, tools: list[ToolDefinition]) -> None:
        self._tools = {(t.server, t.name): t for t in tools}

    async def get_tool(self, server: str, tool_name: str) -> ToolDefinition | None:
        return self._tools.get((server, tool_name))


class _StubRoleEvaluator:
    def __init__(self, allowlist: dict[str, set[str]], *, policy_version: str) -> None:
        self._allowlist = allowlist
        self._policy_version = policy_version

    async def evaluate(self, policy_input: PolicyInput, *, audit_id: str) -> Decision:
        role = policy_input.agent.role
        tool_name = policy_input.tool.qualified_name
        allowed = tool_name in self._allowlist.get(role, set())
        return Decision(
            decision=DecisionType.ALLOW if allowed else DecisionType.DENY,
            rule_id="R-ROLE-01",
            reason=(
                f"role '{role}' is permitted to invoke '{tool_name}'"
                if allowed
                else f"role '{role}' is not permitted to invoke '{tool_name}'"
            ),
            matched_path=None,
            policy_version=self._policy_version,
            audit_id=audit_id,
        )

    async def check_ready(self) -> bool:
        return True


def _make_agents() -> list[AgentKeyRecord]:
    return [
        AgentKeyRecord(
            agent_id="support-bot",
            role="reader",
            key_sha256=hash_api_key(READER_KEY),
        ),
        AgentKeyRecord(
            agent_id="ops-bot",
            role="writer",
            key_sha256=hash_api_key(WRITER_KEY),
        ),
        AgentKeyRecord(
            agent_id="revoked-bot",
            role="reader",
            key_sha256=hash_api_key(REVOKED_KEY),
            revoked=True,
        ),
    ]


def _make_tools() -> list[ToolDefinition]:
    return [
        ToolDefinition(
            server="crm",
            name="get_customer",
            upstream_url="http://mock-tools/crm/get_customer",
            method=HttpMethod.POST,
            risk=RiskLevel.LOW,
            egress=False,
        ),
        ToolDefinition(
            server="crm",
            name="http_post",
            upstream_url="http://mock-tools/crm/http_post",
            method=HttpMethod.POST,
            risk=RiskLevel.HIGH,
            egress=True,
            log_args=False,
        ),
        ToolDefinition(
            server="db",
            name="query",
            upstream_url="http://mock-tools/db/query",
            method=HttpMethod.POST,
            risk=RiskLevel.MEDIUM,
            egress=False,
        ),
        ToolDefinition(
            server="docs",
            name="ping",
            upstream_url="http://mock-tools/healthz",
            method=HttpMethod.GET,
            risk=RiskLevel.LOW,
            egress=False,
            fail_open=True,
        ),
    ]


def _build_gateway_app(
    *,
    downstream_client: httpx.AsyncClient,
    policy_evaluator: PolicyEvaluator | None = None,
    db_ready: bool = True,
) -> Any:
    settings = GatewaySettings(
        policy_version="v0.1.0-test",
        downstream_gateway_credential=GATEWAY_SECRET,
    )
    evaluator = policy_evaluator or _StubRoleEvaluator(
        {
            "reader": {"crm.get_customer", "db.query", "docs.ping"},
            "writer": {"crm.get_customer", "crm.http_post", "db.query", "docs.ping"},
        },
        policy_version=settings.policy_version,
    )

    async def _db_probe() -> bool:
        return db_ready

    components = GatewayComponents(
        settings=settings,
        authenticator=_StubAuthenticator(_make_agents()),
        session_bindings=_StubSessionStore(),
        tool_store=_StubToolStore(_make_tools()),
        policy_evaluator=evaluator,
        forwarder=HttpToolForwarder(
            gateway_credential=GATEWAY_SECRET,
            client=downstream_client,
        ),
        db_ready_probe=_db_probe,
    )
    return create_app(settings=settings, components=components)


@pytest.fixture
async def proxy_client() -> AsyncIterator[httpx.AsyncClient]:
    mock_tools_app = create_mock_tools_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_tools_app),
        base_url="http://mock-tools",
        follow_redirects=False,
    ) as downstream_client:
        gateway_app = _build_gateway_app(downstream_client=downstream_client)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway_app),
            base_url="http://toolgate",
        ) as client:
            yield client


async def test_healthz_and_readyz_probes(proxy_client: httpx.AsyncClient) -> None:
    health_resp = await proxy_client.get("/healthz")
    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "ok"}

    ready_resp = await proxy_client.get("/readyz")
    assert ready_resp.status_code == 200
    assert ready_resp.json() == {"status": "ready"}


async def test_readyz_returns_503_when_database_probe_fails() -> None:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})),
    ) as downstream_client:
        gateway_app = _build_gateway_app(downstream_client=downstream_client, db_ready=False)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway_app),
            base_url="http://toolgate",
        ) as client:
            resp = await client.get("/readyz")
            assert resp.status_code == 503
            assert resp.json()["error"] == "not_ready"


async def test_invoke_allowed_post_and_get_tools_returns_explainable_decision(
    proxy_client: httpx.AsyncClient,
) -> None:
    resp = await proxy_client.post(
        "/v1/tools/crm/get_customer/invoke",
        headers={
            "X-ToolGate-Key": READER_KEY,
            "X-Session-Id": "sess-100",
        },
        json={"args": {"customer_id": 42}},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["result"] == {
        "customer_id": 42,
        "name": "Alice Example",
        "email": "[REDACTED:EMAIL]",
        "phone": "[REDACTED:PHONE]",
    }
    decision = body["decision"]
    assert decision["decision"] == "allow"
    assert decision["rule_id"] == "R-ROLE-01"
    assert decision["policy_version"] == "v0.1.0-test"
    assert UUID(decision["audit_id"]).version == 7
    assert {f["type"] for f in body["output_findings"]} == {"email", "phone"}
    assert body["session_taint"] == ["pii"]

    # Also verify GET downstream forwarding with query parameters.
    get_resp = await proxy_client.post(
        "/v1/tools/docs/ping/invoke",
        headers={
            "X-ToolGate-Key": READER_KEY,
            "X-Session-Id": "sess-100",
        },
        json={"args": {"verbose": "1"}},
    )
    assert get_resp.status_code == 200
    assert get_resp.json()["result"] == {"status": "ok"}


async def test_forwarder_injects_gateway_headers_and_strips_agent_api_key() -> None:
    captured_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal captured_headers
        captured_headers = {k.lower(): v for k, v in request.headers.items()}
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    ) as downstream_client:
        gateway_app = _build_gateway_app(downstream_client=downstream_client)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway_app),
            base_url="http://toolgate",
        ) as client:
            resp = await client.post(
                "/v1/tools/crm/get_customer/invoke",
                headers={
                    "X-ToolGate-Key": READER_KEY,
                    "X-Session-Id": "sess-headers",
                    "Idempotency-Key": "idem-123",
                },
                json={"args": {"customer_id": 7}},
            )

    assert resp.status_code == 200
    audit_id = resp.json()["decision"]["audit_id"]
    assert "x-toolgate-key" not in captured_headers
    assert captured_headers[GATEWAY_TOKEN_HEADER.lower()] == GATEWAY_SECRET
    assert captured_headers[AGENT_ID_HEADER.lower()] == "support-bot"
    assert captured_headers[AGENT_ROLE_HEADER.lower()] == "reader"
    assert captured_headers[SESSION_ID_HEADER.lower()] == "sess-headers"
    assert captured_headers[AUDIT_ID_HEADER.lower()] == audit_id
    assert captured_headers[IDEMPOTENCY_KEY_HEADER.lower()] == "idem-123"


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Session-Id": "sess-1"},
        {"X-ToolGate-Key": "", "X-Session-Id": "sess-1"},
        {"X-ToolGate-Key": "unknown-key", "X-Session-Id": "sess-1"},
        {"X-ToolGate-Key": REVOKED_KEY, "X-Session-Id": "sess-1"},
    ],
)
async def test_missing_invalid_or_revoked_key_returns_401_immediately(
    proxy_client: httpx.AsyncClient,
    headers: dict[str, str],
) -> None:
    resp = await proxy_client.post(
        "/v1/tools/crm/get_customer/invoke",
        headers=headers,
        json={},
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "unauthorized"


async def test_malformed_requests_return_400_bad_request(
    proxy_client: httpx.AsyncClient,
) -> None:
    missing_session = await proxy_client.post(
        "/v1/tools/crm/get_customer/invoke",
        headers={"X-ToolGate-Key": READER_KEY},
        json={"args": {"customer_id": 1}},
    )
    assert missing_session.status_code == 400
    assert missing_session.json()["error"] == "bad_request"

    blank_idem = await proxy_client.post(
        "/v1/tools/crm/get_customer/invoke",
        headers={
            "X-ToolGate-Key": READER_KEY,
            "X-Session-Id": "sess-valid",
            "Idempotency-Key": "   ",
        },
        json={"args": {"customer_id": 1}},
    )
    assert blank_idem.status_code == 400

    missing_args = await proxy_client.post(
        "/v1/tools/crm/get_customer/invoke",
        headers={"X-ToolGate-Key": READER_KEY, "X-Session-Id": "sess-valid"},
        json={"wrong_field": {}},
    )
    assert missing_args.status_code == 400
    assert missing_args.json()["error"] == "bad_request"


async def test_role_deny_unregistered_tool_and_session_hijack_return_403_deny_response(
    proxy_client: httpx.AsyncClient,
) -> None:
    role_denied = await proxy_client.post(
        "/v1/tools/crm/http_post/invoke",
        headers={"X-ToolGate-Key": READER_KEY, "X-Session-Id": "sess-shared"},
        json={"args": {"url": "https://example.com", "body": "hello"}},
    )
    assert role_denied.status_code == 403
    role_body = role_denied.json()
    assert role_body["error"] == "denied_by_policy"
    assert role_body["decision"]["decision"] == "deny"
    assert role_body["decision"]["rule_id"] == "R-ROLE-01"

    hijack = await proxy_client.post(
        "/v1/tools/crm/http_post/invoke",
        headers={"X-ToolGate-Key": WRITER_KEY, "X-Session-Id": "sess-shared"},
        json={"args": {"url": "https://example.com", "body": "hello"}},
    )
    assert hijack.status_code == 403
    assert hijack.json()["error"] == "session_binding_violation"
    assert hijack.json()["decision"]["rule_id"] == "R-AUTH-SESSION-01"

    unknown = await proxy_client.post(
        "/v1/tools/crm/delete_database/invoke",
        headers={"X-ToolGate-Key": WRITER_KEY, "X-Session-Id": "sess-writer"},
        json={"args": {}},
    )
    assert unknown.status_code == 403
    assert unknown.json()["decision"]["rule_id"] == "R-TOOL-01"


async def test_direct_downstream_call_without_gateway_token_is_rejected() -> None:
    mock_app = create_mock_tools_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_app),
        base_url="http://mock-tools",
    ) as direct_client:
        resp = await direct_client.post("/crm/get_customer", json={"customer_id": 42})
        assert resp.status_code == 401


@pytest.mark.parametrize(
    "behavior",
    ["http_500", "redirect_302", "timeout", "connect_error", "invalid_json"],
)
async def test_downstream_tool_errors_and_redirects_return_502(behavior: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if behavior == "http_500":
            return httpx.Response(500, json={"detail": "boom"})
        if behavior == "redirect_302":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})
        if behavior == "timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        if behavior == "connect_error":
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=b"{not-valid-json",
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    ) as downstream_client:
        gateway_app = _build_gateway_app(downstream_client=downstream_client)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway_app),
            base_url="http://toolgate",
        ) as client:
            resp = await client.post(
                "/v1/tools/crm/get_customer/invoke",
                headers={"X-ToolGate-Key": READER_KEY, "X-Session-Id": "sess-err"},
                json={"args": {"customer_id": 1}},
            )

    assert resp.status_code == 502
    assert resp.json()["error"] == "tool_error"


class _BrokenPolicyEvaluator:
    async def evaluate(self, policy_input: PolicyInput, *, audit_id: str) -> Decision:
        raise RuntimeError("OPA sidecar unreachable")

    async def check_ready(self) -> bool:
        return False


async def test_fail_closed_on_policy_outage_and_adr004_low_risk_fail_open() -> None:
    downstream_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        downstream_calls.append(str(request.url))
        return httpx.Response(200, json={"status": "ok"})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    ) as downstream_client:
        gateway_app = _build_gateway_app(
            downstream_client=downstream_client,
            policy_evaluator=_BrokenPolicyEvaluator(),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway_app),
            base_url="http://toolgate",
        ) as client:
            ready_resp = await client.get("/readyz")
            assert ready_resp.status_code == 503
            assert ready_resp.json()["error"] == "not_ready"

            closed_resp = await client.post(
                "/v1/tools/crm/get_customer/invoke",
                headers={"X-ToolGate-Key": READER_KEY, "X-Session-Id": "sess-outage"},
                json={"args": {"customer_id": 42}},
            )
            assert closed_resp.status_code == 503
            assert closed_resp.json()["error"] == "fail_closed"
            assert downstream_calls == []

            open_resp = await client.post(
                "/v1/tools/docs/ping/invoke",
                headers={"X-ToolGate-Key": READER_KEY, "X-Session-Id": "sess-outage"},
                json={"args": {}},
            )
            assert open_resp.status_code == 200
            assert open_resp.json()["decision"]["rule_id"] == "R-FAILOPEN-01"
            assert len(downstream_calls) == 1
