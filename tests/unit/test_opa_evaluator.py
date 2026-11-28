"""Unit tests for OpaSidecarEvaluator and live Rego policy bundle evaluation."""

from __future__ import annotations

import httpx
import pytest

from benchmarks.opa_bridge import OpaReplRunner, create_opa_bridge_app
from toolgate.exceptions import FailClosedError
from toolgate.policy import (
    OpaSidecarEvaluator,
    PolicyAgentContext,
    PolicyGuardsContext,
    PolicyInput,
    PolicySessionContext,
    PolicyToolContext,
)
from toolgate.proxy import RiskLevel
from toolgate.schemas import Finding, FindingType

pytestmark = pytest.mark.unit


def _sample_input(
    *,
    role: str = "reader",
    server: str = "crm",
    tool: str = "get_customer",
    risk: RiskLevel = RiskLevel.LOW,
    egress: bool = False,
    taint: list[str] | None = None,
    findings: list[Finding] | None = None,
    sql_readonly: bool | None = None,
    ssrf_safe: bool | None = None,
) -> PolicyInput:
    return PolicyInput(
        agent=PolicyAgentContext(id="bot-1", role=role),
        session=PolicySessionContext(id="sess-1", taint=taint or []),
        tool=PolicyToolContext(server=server, name=tool, risk=risk, egress=egress),
        args={"sample": "value"},
        findings=findings or [],
        guards=PolicyGuardsContext(sql_readonly=sql_readonly, ssrf_safe=ssrf_safe),
    )


async def test_opa_sidecar_evaluator_evaluates_real_rego_bundle() -> None:
    runner = OpaReplRunner()
    try:
        opa_app = create_opa_bridge_app(runner)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=opa_app),
            base_url="http://opa-local",
        ) as opa_client:
            evaluator = OpaSidecarEvaluator(
                opa_url="http://opa-local",
                policy_version="v0.1.0-opa",
                client=opa_client,
            )
            assert await evaluator.check_ready() is True

            allow_dec = await evaluator.evaluate(
                _sample_input(),
                audit_id="01950000-0000-7000-8000-000000000010",
            )
            assert allow_dec.decision == "allow"
            assert allow_dec.rule_id == "R-ROLE-01"

            redact_dec = await evaluator.evaluate(
                _sample_input(
                    role="writer",
                    server="crm",
                    tool="http_post",
                    risk=RiskLevel.HIGH,
                    egress=True,
                    findings=[Finding(type=FindingType.EMAIL, path="args.body")],
                ),
                audit_id="01950000-0000-7000-8000-000000000011",
            )
            assert redact_dec.decision == "redact"
            assert redact_dec.rule_id == "R-CONTENT-03"
            assert redact_dec.matched_path == "args.body"

            taint_dec = await evaluator.evaluate(
                _sample_input(
                    role="writer",
                    server="crm",
                    tool="http_post",
                    risk=RiskLevel.HIGH,
                    egress=True,
                    taint=["pii"],
                ),
                audit_id="01950000-0000-7000-8000-000000000012",
            )
            assert taint_dec.decision == "deny"
            assert taint_dec.rule_id == "R-TAINT-01"
    finally:
        runner.close()


@pytest.mark.parametrize(
    "failure_mode",
    ["timeout", "http_500", "bad_json", "missing_result", "invalid_decision"],
)
async def test_opa_sidecar_evaluator_fails_closed_on_errors(failure_mode: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(503)
        if failure_mode == "timeout":
            raise httpx.ReadTimeout("opa timeout", request=request)
        if failure_mode == "http_500":
            return httpx.Response(500, text="internal opa error")
        if failure_mode == "bad_json":
            return httpx.Response(200, content=b"{bad")
        if failure_mode == "missing_result":
            return httpx.Response(200, json={})
        return httpx.Response(200, json={"result": {"decision": "unknown_verdict"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        evaluator = OpaSidecarEvaluator(opa_url="http://opa-broken", client=client)
        assert await evaluator.check_ready() is False
        with pytest.raises(FailClosedError):
            await evaluator.evaluate(
                _sample_input(),
                audit_id="01950000-0000-7000-8000-000000000099",
            )
