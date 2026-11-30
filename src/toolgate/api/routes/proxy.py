"""HTTP Tool Proxy endpoint: POST /v1/tools/{server}/{tool}/invoke."""

from __future__ import annotations

import time
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, Header, Path, Security, status
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader

from toolgate.api.deps import GatewayComponents, get_components
from toolgate.audit import AuditWriteEntry, compute_args_hash, generate_audit_id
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


def _elapsed_gateway_us(start_ns: int, downstream_ns: int = 0) -> int:
    return max(0, (time.perf_counter_ns() - start_ns - downstream_ns) // 1000)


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
    """Authenticate caller, evaluate policy, write audit log, and proxy allowed calls."""
    start_ns = time.perf_counter_ns()
    audit_id = generate_audit_id()
    policy_version = components.settings.policy_version
    args_hash = compute_args_hash(payload.args, secret=components.settings.args_hmac_secret)
    qualified_tool = f"{server}.{tool}"

    # 1. Bind X-Session-Id to authenticated agent_id (DESIGN.md Step 1, Threat T6).
    try:
        session_id = await components.session_bindings.bind_or_verify(
            x_session_id,
            principal.agent_id,
        )
    except SessionBindingViolationError as exc:
        hijack_decision = Decision(
            decision=DecisionType.DENY,
            rule_id="R-AUTH-SESSION-01",
            reason=exc.reason,
            matched_path=None,
            policy_version=policy_version,
            audit_id=audit_id,
        )
        await components.audit_store.record(
            AuditWriteEntry(
                audit_id=audit_id,
                session_id=exc.session_id,
                agent_id=principal.agent_id,
                tool=qualified_tool,
                decision=DecisionType.DENY,
                rule_id=hijack_decision.rule_id,
                reason=hijack_decision.reason,
                matched_path=None,
                policy_version=policy_version,
                args_hash=args_hash,
                args_redacted=None,
                findings=[],
                taint_after=[],
                latency_us=_elapsed_gateway_us(start_ns),
            )
        )
        deny = DenyResponse(error="session_binding_violation", decision=hijack_decision)
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=deny.model_dump(mode="json"),
        )

    cleaned_idempotency_key = _normalize_idempotency_key(idempotency_key)

    # 2. Check Idempotency-Key replay / argument mismatch (DESIGN.md Step 2, R-IDEMP-01).
    if cleaned_idempotency_key is not None:
        cached = await components.idempotency_store.check_or_replay(
            agent_id=principal.agent_id,
            idempotency_key=cleaned_idempotency_key,
            args_hash=args_hash,
        )
        if cached is not None:
            return JSONResponse(status_code=cached.status_code, content=cached.response_body)

    # 3. Resolve registered tool metadata; unknown tools default to deny.
    tool_def = await components.tool_store.get_tool(server, tool)
    active_taint = await components.taint_store.get_taint(session_id)

    if tool_def is None:
        unknown_decision = Decision(
            decision=DecisionType.DENY,
            rule_id="R-TOOL-01",
            reason=f"tool '{qualified_tool}' is not registered",
            matched_path=None,
            policy_version=policy_version,
            audit_id=audit_id,
        )
        await components.audit_store.record(
            AuditWriteEntry(
                audit_id=audit_id,
                session_id=session_id,
                agent_id=principal.agent_id,
                tool=qualified_tool,
                decision=DecisionType.DENY,
                rule_id=unknown_decision.rule_id,
                reason=unknown_decision.reason,
                matched_path=None,
                policy_version=policy_version,
                args_hash=args_hash,
                args_redacted=None,
                findings=[],
                taint_after=active_taint,
                latency_us=_elapsed_gateway_us(start_ns),
            )
        )
        deny = DenyResponse(error="denied_by_policy", decision=unknown_decision)
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=deny.model_dump(mode="json"),
        )

    # 4. Run deterministic guards + input scanner & evaluate policy.
    guards_ctx = await components.guard_runner.evaluate(
        server=tool_def.server,
        tool_name=tool_def.name,
        args=payload.args,
    )
    input_scan = components.scanner.scan(payload.args, root_path="args")
    if not tool_def.log_args:
        redacted_args_for_audit = None
    elif not input_scan.findings:
        redacted_args_for_audit = payload.args
    else:
        redacted_args_for_audit = cast(dict[str, Any], components.scanner.redact(payload.args))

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

    # 5. Enforce policy decision & atomic per-session quotas (R-QUOTA-01).
    if decision.decision == DecisionType.DENY:
        await components.audit_store.record(
            AuditWriteEntry(
                audit_id=decision.audit_id,
                session_id=session_id,
                agent_id=principal.agent_id,
                tool=tool_def.qualified_name,
                decision=DecisionType.DENY,
                rule_id=decision.rule_id,
                reason=decision.reason,
                matched_path=decision.matched_path,
                policy_version=decision.policy_version,
                args_hash=args_hash,
                args_redacted=redacted_args_for_audit,
                findings=input_scan.findings,
                taint_after=active_taint,
                latency_us=_elapsed_gateway_us(start_ns),
            )
        )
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
        await components.audit_store.record(
            AuditWriteEntry(
                audit_id=audit_id,
                session_id=session_id,
                agent_id=principal.agent_id,
                tool=tool_def.qualified_name,
                decision=DecisionType.DENY,
                rule_id=quota_decision.rule_id,
                reason=quota_decision.reason,
                matched_path=None,
                policy_version=policy_version,
                args_hash=args_hash,
                args_redacted=redacted_args_for_audit,
                findings=input_scan.findings,
                taint_after=active_taint,
                latency_us=_elapsed_gateway_us(start_ns),
            )
        )
        quota_deny = DenyResponse(error="quota_exceeded", decision=quota_decision)
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content=quota_deny.model_dump(mode="json"),
        )

    # 6. Forward allowed/redacted call to downstream HTTP tool & scan/redact output.
    outbound_args = (
        cast(dict[str, Any], redacted_args_for_audit or components.scanner.redact(payload.args))
        if decision.decision == DecisionType.REDACT
        else payload.args
    )
    tool_t0 = time.perf_counter_ns()
    raw_result = await components.forwarder.forward(
        tool_def,
        outbound_args,
        principal=principal,
        session_id=session_id,
        audit_id=decision.audit_id,
        idempotency_key=cleaned_idempotency_key,
    )
    downstream_ns = time.perf_counter_ns() - tool_t0

    output_scan = components.scanner.scan(raw_result, root_path="result")
    safe_result = components.scanner.redact(raw_result) if output_scan.findings else raw_result
    updated_taint = await components.taint_store.add_taint(
        session_id,
        output_scan.taint_labels,
    )
    combined_findings = [*input_scan.findings, *output_scan.findings]

    await components.audit_store.record(
        AuditWriteEntry(
            audit_id=decision.audit_id,
            session_id=session_id,
            agent_id=principal.agent_id,
            tool=tool_def.qualified_name,
            decision=decision.decision,
            rule_id=decision.rule_id,
            reason=decision.reason,
            matched_path=decision.matched_path,
            policy_version=decision.policy_version,
            args_hash=args_hash,
            args_redacted=redacted_args_for_audit,
            findings=combined_findings,
            taint_after=updated_taint,
            latency_us=_elapsed_gateway_us(start_ns, downstream_ns),
        )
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
