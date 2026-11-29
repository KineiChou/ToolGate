"""Per-session taint state persistence in PostgreSQL (ADR-003, Threats T1 & T3)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.exceptions import FailClosedError

_GET_SESSION_TAINT_SQL = text(
    """
    SELECT taint
    FROM agent_sessions
    WHERE session_id = :session_id
    LIMIT 1
    """
)

_APPEND_SESSION_TAINT_SQL = text(
    """
    UPDATE agent_sessions
    SET taint = ARRAY(
            SELECT DISTINCT unnest(taint || CAST(:new_labels AS TEXT[]))
            ORDER BY 1
        ),
        updated_at = NOW()
    WHERE session_id = :session_id
    RETURNING taint
    """
)


class SessionTaintStore(Protocol):
    """Protocol for reading and appending per-session taint labels."""

    async def get_taint(self, session_id: str) -> list[str]:
        """Return sorted active taint labels for session_id."""

    async def add_taint(self, session_id: str, labels: Iterable[str]) -> list[str]:
        """Atomically union labels into session_id's taint set and return updated labels."""


class PostgresSessionTaintStore:
    """PostgreSQL-backed session taint store operating on agent_sessions.taint."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def get_taint(self, session_id: str) -> list[str]:
        try:
            async with self._engine.connect() as conn:
                result = await conn.execute(
                    _GET_SESSION_TAINT_SQL,
                    {"session_id": session_id},
                )
                raw = result.scalar_one_or_none()
        except SQLAlchemyError as exc:
            raise FailClosedError(
                "Session taint store unavailable; call denied (fail closed)"
            ) from exc

        if not raw:
            return []
        return sorted(str(item) for item in raw)

    async def add_taint(self, session_id: str, labels: Iterable[str]) -> list[str]:
        clean_labels = sorted({lbl.strip() for lbl in labels if lbl.strip()})
        if not clean_labels:
            return await self.get_taint(session_id)

        try:
            async with self._engine.begin() as conn:
                result = await conn.execute(
                    _APPEND_SESSION_TAINT_SQL,
                    {"session_id": session_id, "new_labels": clean_labels},
                )
                updated = result.scalar_one_or_none()
        except SQLAlchemyError as exc:
            raise FailClosedError(
                "Failed to update session taint; call denied (fail closed)"
            ) from exc

        if not updated:
            return clean_labels
        return sorted(str(item) for item in updated)


class InMemorySessionTaintStore:
    """In-memory session taint store for isolated unit tests and offline benchmarks."""

    def __init__(self) -> None:
        self._taints: dict[str, set[str]] = {}

    async def get_taint(self, session_id: str) -> list[str]:
        return sorted(self._taints.get(session_id, set()))

    async def add_taint(self, session_id: str, labels: Iterable[str]) -> list[str]:
        bucket = self._taints.setdefault(session_id, set())
        for label in labels:
            cleaned = label.strip()
            if cleaned:
                bucket.add(cleaned)
        return sorted(bucket)
