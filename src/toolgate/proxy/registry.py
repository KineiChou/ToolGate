"""Registered tool metadata and PostgreSQL tool store."""

from __future__ import annotations

from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.exceptions import FailClosedError

_SELECT_TOOL_SQL = text(
    """
    SELECT server, name, upstream_url, http_method, timeout_ms,
           risk, egress, fail_open, log_args
    FROM registered_tools
    WHERE server = :server AND name = :name AND enabled = TRUE
    LIMIT 1
    """
)


class RiskLevel(StrEnum):
    """Declared blast-radius tier for a registered tool."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class HttpMethod(StrEnum):
    """Supported HTTP verbs for downstream tool forwarding."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"


class ToolDefinition(BaseModel):
    """Metadata and security attributes for one registered HTTP tool."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9_-]+$")
    name: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9_-]+$")
    upstream_url: str = Field(min_length=1)
    method: HttpMethod = HttpMethod.POST
    timeout_ms: int = Field(default=5000, ge=50, le=60000)
    risk: RiskLevel
    egress: bool
    fail_open: bool = False
    log_args: bool = True

    @property
    def qualified_name(self) -> str:
        """Canonical 'server.name' identifier used in policy and audit records."""
        return f"{self.server}.{self.name}"

    @model_validator(mode="after")
    def _validate_invariants(self) -> ToolDefinition:
        if not (
            self.upstream_url.startswith("http://") or self.upstream_url.startswith("https://")
        ):
            msg = f"Tool '{self.qualified_name}' upstream_url must use http:// or https://"
            raise ValueError(msg)
        if self.fail_open and self.risk != RiskLevel.LOW:
            msg = (
                f"Tool '{self.qualified_name}' sets fail_open=True with risk='{self.risk}'; "
                "ADR-004 permits fail_open only on risk='low' tools"
            )
            raise ValueError(msg)
        return self


class ToolStore(Protocol):
    """Protocol for resolving registered downstream tool definitions."""

    async def get_tool(self, server: str, tool_name: str) -> ToolDefinition | None:
        """Return the active ToolDefinition for (server, tool_name), or None if unknown."""


class PostgresToolStore:
    """PostgreSQL-backed tool lookup querying the registered_tools table."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def get_tool(self, server: str, tool_name: str) -> ToolDefinition | None:
        try:
            async with self._engine.connect() as conn:
                result = await conn.execute(
                    _SELECT_TOOL_SQL,
                    {"server": server, "name": tool_name},
                )
                row = result.mappings().first()
        except SQLAlchemyError as exc:
            raise FailClosedError(
                "Tool registry database unavailable; call denied (fail closed)"
            ) from exc

        if row is None:
            return None

        try:
            return ToolDefinition(
                server=str(row["server"]),
                name=str(row["name"]),
                upstream_url=str(row["upstream_url"]),
                method=HttpMethod(str(row["http_method"])),
                timeout_ms=int(row["timeout_ms"]),
                risk=RiskLevel(str(row["risk"])),
                egress=bool(row["egress"]),
                fail_open=bool(row["fail_open"]),
                log_args=bool(row["log_args"]),
            )
        except (ValidationError, ValueError) as exc:
            raise FailClosedError(
                f"Invalid tool metadata for '{server}.{tool_name}'; call denied (fail closed)"
            ) from exc
