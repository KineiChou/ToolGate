"""HTTP Tool Proxy endpoint: POST /v1/tools/{server}/{tool}/invoke."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Header, Path, Security, status
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader

from toolgate.api.deps import GatewayComponents, get_components
from toolgate.audit import compute_args_hash, generate_audit_id
from toolgate.auth import AgentPrincipal
from toolgate.exceptions import BadRequestError, FailClosedError, SessionBindingViolationError
from toolgate.policy import (
    PolicyAgentContext,
    PolicyInput,
    PolicySessionContext,
    PolicyToolContext,
)
from toolgate.proxy import RiskLevel
from toolgate.schemas import Decision, DecisionType, DenyResponse, InvokeRequest, InvokeResponse

router = APIRouter(tags=["proxy"])

agent_key_scheme = APIKeyHeader(
    name="X-ToolGate-Key",
    scheme_name="AgentKey",
    auto_error=False,
    description="Per-agent key mapped to agent identity and role.",
)


async def require_agent_principal(
    api_key: Annotated[str | None, Security(agent_key_scheme)],
    components: Annotated[GatewayComponents, Depends(get_components)],
) -> AgentPrincipal:
    """Authenticate X-ToolGate-Key before body schema validation errors are surfaced."""
    return await components.authenticator.authenticate(api_key)


def _normalize_idempotency_key(raw_key: str | None) -> str | None:
    if raw_key is None:
        return None
    cleaned = raw_key.strip()
    if not cleaned:
        raise BadRequestError("Idempotency-Key header must not be blank when provided")
    return cleaned


@router.post(
    "/v1/tools/{server}/{tool}/invoke",
    response_model=InvokeResponse,
    responses={
        status.HTTP_403_FORBIDDEN: {"model": DenyResponse},
    },
)
async def invoke_tool(
    server: Annotated[str, Path(min_length=1)],
    tool: Annotated[str, Path(min_length=1)],
    principal: Annotated[AgentPrincipal, Depends(require_agent_principal)],
    payload: InvokeRequest,
    components: Annotated[GatewayComponents, Depends(get_components)],
    x_session_id: Annotated[str | None, Header(alias="X-Session-Id")] = None,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> InvokeResponse | JSONResponse:
    """Authenticate caller, evaluate tool policy, and proxy allowed calls downstream."""
    audit_id = generate_audit_id()
    policy_version = components.settings.policy_version

    # 1. Bind X-Session-Id to authenticated agent_id (DESIGN.md Step 1, Threat T6).
    try:
        session_id = await components.session_bindings.bind_or_verify(
            x_session_id,
            principal.agent_id,
        )
    except SessionBindingViolationError as exc:
        deny = DenyResponse(
            error="session_binding_violation",
            decision=Decision(
                decision=DecisionType.DENY,
                rule_id="R-AUTH-SESSION-01",
                reason=exc.reason,
                matched_path=None,
                policy_version=policy_version,
                audit_id=audit_id,
            ),
        )
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=deny.model_dump(mode="json"),
        )

    cleaned_idempotency_key = _normalize_idempotency_key(idempotency_key)
    args_hash = compute_args_hash(payload.args, secret=components.settings.args_hmac_secret)

    # 2. Check Idempotency-Key replay / argument mismatch (DESIGN.md Step 2, R-IDEMP-01).
    if cleaned_idempotency_key is not None:
        cached = await components.idempotency_store.check_or_replay(
            agent_id=principal.agent_id,
            idempotency_key=cleaned_idempotency_key,
            args_hash=args_hash,
        )
        if cached is not None:
            return JSONResponse(status_code=cached.status_code, content=cached.response_body)

    # 3. Resolve registered tool metadata from PostgreSQL; unknown tools default to deny.
    tool_def = await components.tool_store.get_tool(server, tool)
    if tool_def is None:
        deny = DenyResponse(
            error="denied_by_policy",
            decision=Decision(
                decision=DecisionType.DENY,
                rule_id="R-TOOL-01",
                reason=f"tool '{server}.{tool}' is not registered",
                matched_path=None,
                policy_version=policy_version,
                audit_id=audit_id,
            ),
        )
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=deny.model_dump(mode="json"),
        )

    # 3. Load session taint, run deterministic guards + input scanner & evaluate policy.
    active_taint = await components.taint_store.get_taint(session_id)
    guards_ctx = await components.guard_runner.evaluate(
        server=tool_def.server,
        tool_name=tool_def.name,
        args=payload.args,
    )
    input_scan = components.scanner.scan(payload.args, root_path="args")
    policy_input = PolicyInput(
        agent=PolicyAgentContext(id=principal.agent_id, role=principal.role),
        session=PolicySessionContext(id=session_id, taint=active_taint),
        tool=PolicyToolContext(
            server=tool_def.server,
            name=tool_def.name,
            risk=tool_def.risk,
            egress=tool_def.egress,
        ),
        args=payload.args,
        findings=input_scan.findings,
        guards=guards_ctx,
    )

    try:
        decision = await components.policy_evaluator.evaluate(policy_input, audit_id=audit_id)
    except Exception as exc:
        if tool_def.fail_open and tool_def.risk == RiskLevel.LOW:
            decision = Decision(
                decision=DecisionType.ALLOW,
                rule_id="R-FAILOPEN-01",
                reason=(
                    f"policy engine unavailable; allowed via explicit fail_open on low-risk "
                    f"tool '{tool_def.qualified_name}'"
                ),
                matched_path=None,
                policy_version=policy_version,
                audit_id=audit_id,
            )
        else:
            raise FailClosedError(
                "Gateway could not evaluate policy; call denied (fail closed)"
            ) from exc

    # 4. Enforce policy decision & atomic per-session quotas (R-QUOTA-01).
    if decision.decision == DecisionType.DENY:
        deny = DenyResponse(error="denied_by_policy", decision=decision)
        deny_body = deny.model_dump(mode="json")
        if cleaned_idempotency_key is not None:
            await components.idempotency_store.save_response(
                agent_id=principal.agent_id,
                idempotency_key=cleaned_idempotency_key,
                args_hash=args_hash,
                audit_id=decision.audit_id,
                status_code=status.HTTP_403_FORBIDDEN,
                response_body=deny_body,
            )
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content=deny_body)

    quota_verdict = await components.quota_store.check_and_increment(
        session_id=session_id,
        agent_id=principal.agent_id,
        is_high_risk=(tool_def.risk == RiskLevel.HIGH),
    )
    if not quota_verdict.allowed:
        quota_decision = Decision(
            decision=DecisionType.DENY,
            rule_id="R-QUOTA-01",
            reason=quota_verdict.reason or "session quota exceeded",
            matched_path=None,
            policy_version=policy_version,
            audit_id=audit_id,
        )
        quota_deny = DenyResponse(error="quota_exceeded", decision=quota_decision)
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content=quota_deny.model_dump(mode="json"),
        )

    # 5. Forward allowed/redacted call to downstream HTTP tool & scan/redact output.
    outbound_args = (
        components.scanner.redact(payload.args)
        if decision.decision == DecisionType.REDACT
        else payload.args
    )
    raw_result = await components.forwarder.forward(
        tool_def,
        outbound_args,
        principal=principal,
        session_id=session_id,
        audit_id=decision.audit_id,
        idempotency_key=cleaned_idempotency_key,
    )

    output_scan = components.scanner.scan(raw_result, root_path="result")
    safe_result = components.scanner.redact(raw_result) if output_scan.findings else raw_result
    updated_taint = await components.taint_store.add_taint(
        session_id,
        output_scan.taint_labels,
    )

    invoke_resp = InvokeResponse(
        result=safe_result,
        decision=decision,
        output_findings=output_scan.findings,
        session_taint=updated_taint,
    )
    if cleaned_idempotency_key is not None:
        await components.idempotency_store.save_response(
            agent_id=principal.agent_id,
            idempotency_key=cleaned_idempotency_key,
            args_hash=args_hash,
            audit_id=decision.audit_id,
            status_code=status.HTTP_200_OK,
            response_body=invoke_resp.model_dump(mode="json"),
        )

    return invoke_resp
