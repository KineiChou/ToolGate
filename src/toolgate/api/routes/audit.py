"""Forensic audit log query endpoints: GET /v1/audit/decisions and /{audit_id}."""

from __future__ import annotations

import hmac
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query, Security, status
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader

from toolgate.api.deps import GatewayComponents, get_components
from toolgate.audit import AuditQueryFilters
from toolgate.exceptions import AuthenticationError, BadRequestError
from toolgate.schemas import AuditListResponse, AuditRecord, DecisionType, ErrorResponse

router = APIRouter(tags=["audit"])

audit_key_scheme = APIKeyHeader(
    name="X-ToolGate-Audit-Key",
    scheme_name="AuditKey",
    auto_error=False,
    description="Read-only investigator key.",
)


def require_audit_key(
    api_key: Annotated[str | None, Security(audit_key_scheme)],
    components: Annotated[GatewayComponents, Depends(get_components)],
) -> None:
    """Authenticate X-ToolGate-Audit-Key in constant time."""
    if api_key is None or not api_key.strip():
        raise AuthenticationError("Missing X-ToolGate-Audit-Key header")
    if not hmac.compare_digest(api_key, components.settings.toolgate_audit_key):
        raise AuthenticationError("Invalid X-ToolGate-Audit-Key")


@router.get(
    "/v1/audit/decisions",
    response_model=AuditListResponse,
    dependencies=[Depends(require_audit_key)],
)
async def list_decisions(
    components: Annotated[GatewayComponents, Depends(get_components)],
    session_id: Annotated[str | None, Query()] = None,
    agent_id: Annotated[str | None, Query()] = None,
    tool: Annotated[str | None, Query()] = None,
    decision: Annotated[DecisionType | None, Query()] = None,
    rule_id: Annotated[str | None, Query()] = None,
    from_ts: Annotated[datetime | None, Query(alias="from")] = None,
    to_ts: Annotated[datetime | None, Query(alias="to")] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    cursor: Annotated[str | None, Query()] = None,
) -> AuditListResponse:
    """Query decision audit records ordered newest-first."""
    filters = AuditQueryFilters(
        session_id=session_id,
        agent_id=agent_id,
        tool=tool,
        decision=decision,
        rule_id=rule_id,
        from_ts=from_ts,
        to_ts=to_ts,
        limit=limit,
        cursor=cursor,
    )
    return await components.audit_store.list_decisions(filters)


@router.get(
    "/v1/audit/decisions/{audit_id}",
    response_model=AuditRecord,
    dependencies=[Depends(require_audit_key)],
)
async def get_decision(
    audit_id: Annotated[str, Path(min_length=1)],
    components: Annotated[GatewayComponents, Depends(get_components)],
) -> AuditRecord | JSONResponse:
    """Fetch a single decision audit record by its UUIDv7 identifier."""
    try:
        normalized_id = str(UUID(audit_id))
    except ValueError as exc:
        raise BadRequestError("audit_id must be a valid UUID") from exc

    record = await components.audit_store.get_decision(normalized_id)
    if record is None:
        err = ErrorResponse(error="not_found", detail=f"Audit record '{normalized_id}' not found")
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content=err.model_dump(exclude_none=True),
        )
    return record
