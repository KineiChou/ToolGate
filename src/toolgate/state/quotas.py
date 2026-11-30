"""Transactional per-session call rate and high-risk quotas (Rule R-QUOTA-01, Threat T5)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.exceptions import FailClosedError

DEFAULT_MAX_CALLS_PER_MINUTE = 60
DEFAULT_MAX_HIGH_RISK_CALLS = 5
_WINDOW_SECONDS = 60.0

_ENSURE_QUOTA_ROW_SQL = text(
    """
    INSERT INTO caller_quotas (session_id, agent_id)
    VALUES (:session_id, :agent_id)
    ON CONFLICT (session_id) DO NOTHING
    """
)

_LOCK_QUOTA_ROW_SQL = text(
    """
    SELECT window_start, total_calls, high_risk_calls
    FROM caller_quotas
    WHERE session_id = :session_id
    FOR UPDATE
    """
)

_UPDATE_QUOTA_ROW_SQL = text(
    """
    UPDATE caller_quotas
    SET window_start = :window_start,
        total_calls = :total_calls,
        high_risk_calls = :high_risk_calls
    WHERE session_id = :session_id
    """
)


@dataclass(frozen=True, slots=True)
class QuotaVerdict:
    """Result of an atomic quota check-and-increment operation."""

    allowed: bool
    reason: str | None = None


class QuotaStore(Protocol):
    """Protocol for atomic per-session call-rate and high-risk call enforcement."""

    async def check_and_increment(
        self,
        *,
        session_id: str,
        agent_id: str,
        is_high_risk: bool,
    ) -> QuotaVerdict:
        """Atomically verify session caps and increment counters when allowed."""


class PostgresQuotaStore:
    """PostgreSQL transactional quota store using row-level SELECT ... FOR UPDATE."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        max_calls_per_minute: int = DEFAULT_MAX_CALLS_PER_MINUTE,
        max_high_risk_calls: int = DEFAULT_MAX_HIGH_RISK_CALLS,
    ) -> None:
        self._engine = engine
        self._max_calls_per_min = max_calls_per_minute
        self._max_high_risk = max_high_risk_calls

    async def check_and_increment(
        self,
        *,
        session_id: str,
        agent_id: str,
        is_high_risk: bool,
    ) -> QuotaVerdict:
        now = datetime.now(UTC)
        try:
            async with self._engine.begin() as conn:
                await conn.execute(
                    _ENSURE_QUOTA_ROW_SQL,
                    {"session_id": session_id, "agent_id": agent_id},
                )
                locked = await conn.execute(
                    _LOCK_QUOTA_ROW_SQL,
                    {"session_id": session_id},
                )
                row = locked.mappings().first()
                if row is None:
                    raise FailClosedError("Quota row missing after insert")

                window_start: datetime = row["window_start"]
                if window_start.tzinfo is None:
                    window_start = window_start.replace(tzinfo=UTC)
                total_calls = int(row["total_calls"])
                high_risk_calls = int(row["high_risk_calls"])

                if (now - window_start).total_seconds() >= _WINDOW_SECONDS:
                    window_start = now
                    total_calls = 0

                if total_calls >= self._max_calls_per_min:
                    return QuotaVerdict(
                        allowed=False,
                        reason=(
                            f"session '{session_id}' exceeded rate cap of "
                            f"{self._max_calls_per_min} calls/min"
                        ),
                    )

                if is_high_risk and high_risk_calls >= self._max_high_risk:
                    return QuotaVerdict(
                        allowed=False,
                        reason=(
                            f"session '{session_id}' exceeded high-risk cap of "
                            f"{self._max_high_risk} calls/session"
                        ),
                    )

                await conn.execute(
                    _UPDATE_QUOTA_ROW_SQL,
                    {
                        "session_id": session_id,
                        "window_start": window_start,
                        "total_calls": total_calls + 1,
                        "high_risk_calls": high_risk_calls + (1 if is_high_risk else 0),
                    },
                )
                return QuotaVerdict(allowed=True)
        except SQLAlchemyError as exc:
            raise FailClosedError("Quota database unavailable; call denied (fail closed)") from exc


@dataclass(slots=True)
class _MemQuotaBucket:
    window_start: datetime
    total_calls: int = 0
    high_risk_calls: int = 0


class InMemoryQuotaStore:
    """Async-locked in-memory QuotaStore preventing concurrent race leaks in tests."""

    def __init__(
        self,
        *,
        max_calls_per_minute: int = DEFAULT_MAX_CALLS_PER_MINUTE,
        max_high_risk_calls: int = DEFAULT_MAX_HIGH_RISK_CALLS,
    ) -> None:
        self._max_calls_per_min = max_calls_per_minute
        self._max_high_risk = max_high_risk_calls
        self._buckets: dict[str, _MemQuotaBucket] = {}
        self._lock = asyncio.Lock()

    async def check_and_increment(
        self,
        *,
        session_id: str,
        agent_id: str,
        is_high_risk: bool,
    ) -> QuotaVerdict:
        del agent_id
        now = datetime.now(UTC)
        async with self._lock:
            bucket = self._buckets.get(session_id)
            if bucket is None:
                bucket = _MemQuotaBucket(window_start=now)
                self._buckets[session_id] = bucket
            elif now - bucket.window_start >= timedelta(seconds=_WINDOW_SECONDS):
                bucket.window_start = now
                bucket.total_calls = 0

            if bucket.total_calls >= self._max_calls_per_min:
                return QuotaVerdict(
                    allowed=False,
                    reason=(
                        f"session '{session_id}' exceeded rate cap of "
                        f"{self._max_calls_per_min} calls/min"
                    ),
                )

            if is_high_risk and bucket.high_risk_calls >= self._max_high_risk:
                return QuotaVerdict(
                    allowed=False,
                    reason=(
                        f"session '{session_id}' exceeded high-risk cap of "
                        f"{self._max_high_risk} calls/session"
                    ),
                )

            bucket.total_calls += 1
            if is_high_risk:
                bucket.high_risk_calls += 1
            return QuotaVerdict(allowed=True)
