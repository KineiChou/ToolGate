"""Downstream HTTP/MCP tool forwarding and registered tool metadata."""

from toolgate.proxy.forwarder import (
    AGENT_ID_HEADER,
    AGENT_ROLE_HEADER,
    AUDIT_ID_HEADER,
    GATEWAY_TOKEN_HEADER,
    IDEMPOTENCY_KEY_HEADER,
    SESSION_ID_HEADER,
    HttpToolForwarder,
)
from toolgate.proxy.registry import (
    HttpMethod,
    PostgresToolStore,
    RiskLevel,
    ToolDefinition,
    ToolStore,
)

__all__ = [
    "AGENT_ID_HEADER",
    "AGENT_ROLE_HEADER",
    "AUDIT_ID_HEADER",
    "GATEWAY_TOKEN_HEADER",
    "IDEMPOTENCY_KEY_HEADER",
    "SESSION_ID_HEADER",
    "HttpMethod",
    "HttpToolForwarder",
    "PostgresToolStore",
    "RiskLevel",
    "ToolDefinition",
    "ToolStore",
]
