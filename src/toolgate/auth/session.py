"""PostgreSQL session binding enforcement preventing cross-agent hijacking (Threat T6)."""

from __future__ import annotations

from typing import Protocol

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.exceptions import BadRequestError, FailClosedError, SessionBindingViolationError

MAX_SESSION_ID_LENGTH = 128

_BIND_OR_GET_OWNER_SQL = text(
    """
    WITH inserted AS (
        INSERT INTO agent_sessions (session_id, agent_id)
        VALUES (:session_id, :agent_id)
        ON CONFLICT (session_id) DO NOTHING
        RETURNING agent_id
    )
    SELECT agent_id FROM inserted
    UNION ALL
    SELECT agent_id FROM agent_sessions WHERE session_id = :session_id
    LIMIT 1
    """
)


class SessionBindingStore(Protocol):
    """Protocol for binding X-Session-Id to an authenticated agent_id."""

    async def bind_or_verify(self, session_id: str | None, agent_id: str) -> str:
        """Validate session_id and atomically bind it to agent_id on first sight."""


def validate_session_id(raw_session_id: str | None) -> str:
    """Validate orchestrator-supplied X-Session-Id header."""
    if raw_session_id is None:
        raise BadRequestError("Missing X-Session-Id header")
    cleaned = raw_session_id.strip()
    if not cleaned:
        raise BadRequestError("X-Session-Id header must not be empty")
    if len(cleaned) > MAX_SESSION_ID_LENGTH:
        raise BadRequestError(f"X-Session-Id exceeds {MAX_SESSION_ID_LENGTH} characters")
    return cleaned


class PostgresSessionBindingStore:
    """PostgreSQL-backed session ownership store using atomic INSERT ... ON CONFLICT."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def bind_or_verify(self, session_id: str | None, agent_id: str) -> str:
        cleaned = validate_session_id(session_id)
        try:
            async with self._engine.begin() as conn:
                result = await conn.execute(
                    _BIND_OR_GET_OWNER_SQL,
                    {"session_id": cleaned, "agent_id": agent_id},
                )
                owner = result.scalar_one_or_none()
        except SQLAlchemyError as exc:
            raise FailClosedError(
                "Session database unavailable; call denied (fail closed)"
            ) from exc

        if owner is None:
            raise FailClosedError("Failed to persist session binding; call denied (fail closed)")

        if str(owner) != agent_id:
            raise SessionBindingViolationError(session_id=cleaned, agent_id=agent_id)

        return cleaned
