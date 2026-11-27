"""Policy evaluation interface and PostgreSQL role-permission evaluator (R-ROLE-01)."""

from __future__ import annotations

from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.db.engine import check_db_ready
from toolgate.proxy.registry import RiskLevel
from toolgate.schemas import Decision, DecisionType, Finding

_CHECK_ROLE_PERMISSION_SQL = text(
    """
    SELECT 1
    FROM role_permissions
    WHERE role = :role AND tool IN (:tool, '*')
    LIMIT 1
    """
)


class PolicyAgentContext(BaseModel):
    """Agent identity block inside OPA policy input."""

    model_config = ConfigDict(frozen=True)

    id: str
    role: str


class PolicySessionContext(BaseModel):
    """Session identifier and active taint labels inside OPA policy input."""

    model_config = ConfigDict(frozen=True)

    id: str
    taint: list[str] = Field(default_factory=list)


class PolicyToolContext(BaseModel):
    """Registered tool metadata inside OPA policy input."""

    model_config = ConfigDict(frozen=True)

    server: str
    name: str
    risk: RiskLevel
    egress: bool

    @property
    def qualified_name(self) -> str:
        return f"{self.server}.{self.name}"


class PolicyGuardsContext(BaseModel):
    """Deterministic guard verdicts supplied to policy evaluation."""

    model_config = ConfigDict(frozen=True)

    sql_readonly: bool | None = None
    ssrf_safe: bool | None = None


class PolicyInput(BaseModel):
    """Canonical JSON input structure sent to policy evaluation (DESIGN.md §Policy Model)."""

    model_config = ConfigDict(frozen=True)

    agent: PolicyAgentContext
    session: PolicySessionContext
    tool: PolicyToolContext
    args: dict[str, Any]
    findings: list[Finding] = Field(default_factory=list)
    guards: PolicyGuardsContext = Field(default_factory=PolicyGuardsContext)


class PolicyEvaluator(Protocol):
    """Interface implemented by PostgresRoleEvaluator and the OPA sidecar client."""

    async def evaluate(self, policy_input: PolicyInput, *, audit_id: str) -> Decision:
        """Evaluate a tool call and return an explainable Decision."""

    async def check_ready(self) -> bool:
        """Return True if the policy backend is reachable and healthy."""


class PostgresRoleEvaluator:
    """Evaluates R-ROLE-01 role allowlists against PostgreSQL role_permissions.

    Used until the OPA/Rego sidecar evaluator replaces or augments policy evaluation
    in the next milestone.
    """

    def __init__(self, engine: AsyncEngine, *, policy_version: str = "v0.1.0") -> None:
        self._engine = engine
        self._policy_version = policy_version

    async def evaluate(self, policy_input: PolicyInput, *, audit_id: str) -> Decision:
        role = policy_input.agent.role
        tool_name = policy_input.tool.qualified_name

        async with self._engine.connect() as conn:
            result = await conn.execute(
                _CHECK_ROLE_PERMISSION_SQL,
                {"role": role, "tool": tool_name},
            )
            permitted = result.scalar_one_or_none() is not None

        if permitted:
            return Decision(
                decision=DecisionType.ALLOW,
                rule_id="R-ROLE-01",
                reason=f"role '{role}' is permitted to invoke '{tool_name}'",
                matched_path=None,
                policy_version=self._policy_version,
                audit_id=audit_id,
            )

        return Decision(
            decision=DecisionType.DENY,
            rule_id="R-ROLE-01",
            reason=f"role '{role}' is not permitted to invoke '{tool_name}'",
            matched_path=None,
            policy_version=self._policy_version,
            audit_id=audit_id,
        )

    async def check_ready(self) -> bool:
        return await check_db_ready(self._engine)
