"""Domain exceptions mapped to OpenAPI HTTP responses by the gateway."""

from __future__ import annotations


class ToolGateError(Exception):
    """Base exception for handled gateway errors."""


class BadRequestError(ToolGateError):
    """400 Bad Request (malformed headers, path params, or JSON body)."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class AuthenticationError(ToolGateError):
    """401 Unauthorized (missing, unknown, or revoked X-ToolGate-Key)."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class SessionBindingViolationError(ToolGateError):
    """403 Forbidden when an agent attempts to use another agent's X-Session-Id."""

    def __init__(self, session_id: str, agent_id: str) -> None:
        detail = f"session '{session_id}' is bound to a different agent; denied for '{agent_id}'"
        super().__init__(detail)
        self.session_id = session_id
        self.agent_id = agent_id
        self.reason = detail


class IdempotencyConflictError(ToolGateError):
    """409 Conflict when an Idempotency-Key is reused with altered arguments (R-IDEMP-01)."""

    def __init__(self, idempotency_key: str) -> None:
        detail = (
            f"Idempotency-Key '{idempotency_key}' was already used with different arguments "
            "(rule R-IDEMP-01)"
        )
        super().__init__(detail)
        self.idempotency_key = idempotency_key
        self.detail = detail


class DownstreamToolError(ToolGateError):
    """502 Bad Gateway when an allowed call fails at the downstream tool."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class FailClosedError(ToolGateError):
    """503 Service Unavailable when an internal/dependency error forces a deny."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail
