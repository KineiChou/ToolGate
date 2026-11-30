"""Pydantic request/response models matching docs/openapi.yaml."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DecisionType(StrEnum):
    """Policy verdict types defined in DESIGN.md."""

    ALLOW = "allow"
    REDACT = "redact"
    DENY = "deny"


class FindingType(StrEnum):
    """Scanner finding categories defined in docs/openapi.yaml."""

    EMAIL = "email"
    PHONE = "phone"
    ADDRESS = "address"
    CREDIT_CARD = "credit_card"
    SECRET = "secret"  # noqa: S105
    INJECTION_PATTERN = "injection_pattern"


class Decision(BaseModel):
    """Explainable policy decision stamped onto every gateway response."""

    model_config = ConfigDict(frozen=True)

    decision: DecisionType
    rule_id: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    matched_path: str | None = None
    policy_version: str = Field(min_length=1)
    audit_id: str = Field(min_length=1)


class Finding(BaseModel):
    """Finding type and JSON path only; raw matched values are never exposed."""

    model_config = ConfigDict(frozen=True)

    type: FindingType
    path: str = Field(min_length=1)


class InvokeRequest(BaseModel):
    """Request body for POST /v1/tools/{server}/{tool}/invoke."""

    model_config = ConfigDict(extra="forbid")

    args: dict[str, Any]


class InvokeResponse(BaseModel):
    """200 response for allowed (or redacted) tool calls."""

    result: Any
    decision: Decision
    output_findings: list[Finding] = Field(default_factory=list)
    session_taint: list[str] = Field(default_factory=list)


class DenyResponse(BaseModel):
    """403 / 429 response for denied tool calls."""

    error: str
    decision: Decision


class ErrorResponse(BaseModel):
    """Error payload for 400, 401, 409, 502, and 503 responses."""

    error: str
    detail: str | None = None


class AuditRecord(BaseModel):
    """Persisted decision record returned by /v1/audit/decisions (docs/openapi.yaml)."""

    model_config = ConfigDict(frozen=True)

    audit_id: str
    ts: datetime
    session_id: str
    agent_id: str
    tool: str
    decision: DecisionType
    rule_id: str
    reason: str
    matched_path: str | None = None
    policy_version: str
    args_hash: str | None = None
    args_redacted: dict[str, Any] | None = None
    findings: list[Finding] = Field(default_factory=list)
    taint_after: list[str] = Field(default_factory=list)
    latency_us: int = Field(ge=0)


class AuditListResponse(BaseModel):
    """Paginated response for GET /v1/audit/decisions."""

    items: list[AuditRecord]
    next_cursor: str | None = None
