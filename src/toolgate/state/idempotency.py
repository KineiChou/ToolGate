"""Idempotency-Key lookup and replay storage (Rule R-IDEMP-01, Threat T5)."""

from __future__ import annotations

import asyncio
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.exceptions import FailClosedError, IdempotencyConflictError

DEFAULT_IDEMPOTENCY_TTL_SECONDS = 86400

_SELECT_IDEMPOTENCY_SQL = text(
    """
    SELECT args_hash, audit_id, status_code, response_json
    FROM idempotency_keys
    WHERE agent_id = :agent_id
      AND idempotency_key = :idempotency_key
      AND expires_at > NOW()
    LIMIT 1
    """
)

_UPSERT_IDEMPOTENCY_SQL = text(
    """
    INSERT INTO idempotency_keys (
        agent_id, idempotency_key, args_hash, audit_id, status_code, response_json, expires_at
    )
    VALUES (
        :agent_id, :idempotency_key, :args_hash, CAST(:audit_id AS UUID),
        :status_code, CAST(:response_json AS JSONB), :expires_at
    )
    ON CONFLICT (agent_id, idempotency_key) DO NOTHING
    """
)


@dataclass(frozen=True, slots=True)
class CachedIdempotentResponse:
    """Stored HTTP status code and JSON body for an idempotent replay."""

    status_code: int
    response_body: dict[str, Any]
    audit_id: str


class IdempotencyStore(Protocol):
    """Protocol for checking and storing Idempotency-Key execution outcomes."""

    async def check_or_replay(
        self,
        *,
        agent_id: str,
        idempotency_key: str,
        args_hash: bytes,
    ) -> CachedIdempotentResponse | None:
        """Return cached response if matching args_hash exists; raise 409 if mismatched."""

    async def save_response(
        self,
        *,
        agent_id: str,
        idempotency_key: str,
        args_hash: bytes,
        audit_id: str,
        status_code: int,
        response_body: dict[str, Any],
    ) -> None:
        """Persist response for subsequent retries carrying the same Idempotency-Key."""


class PostgresIdempotencyStore:
    """PostgreSQL-backed Idempotency-Key cache operating on idempotency_keys."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        ttl_seconds: int = DEFAULT_IDEMPOTENCY_TTL_SECONDS,
    ) -> None:
        self._engine = engine
        self._ttl_seconds = ttl_seconds

    async def check_or_replay(
        self,
        *,
        agent_id: str,
        idempotency_key: str,
        args_hash: bytes,
    ) -> CachedIdempotentResponse | None:
        try:
            async with self._engine.connect() as conn:
                result = await conn.execute(
                    _SELECT_IDEMPOTENCY_SQL,
                    {"agent_id": agent_id, "idempotency_key": idempotency_key},
                )
                row = result.mappings().first()
        except SQLAlchemyError as exc:
            raise FailClosedError(
                "Idempotency store unavailable; call denied (fail closed)"
            ) from exc

        if row is None:
            return None

        stored_hash = bytes(row["args_hash"])
        if not hmac.compare_digest(stored_hash, args_hash):
            raise IdempotencyConflictError(idempotency_key)

        raw_json = row["response_json"]
        parsed_body = json.loads(raw_json) if isinstance(raw_json, str) else dict(raw_json)
        return CachedIdempotentResponse(
            status_code=int(row["status_code"]),
            response_body=parsed_body,
            audit_id=str(row["audit_id"]),
        )

    async def save_response(
        self,
        *,
        agent_id: str,
        idempotency_key: str,
        args_hash: bytes,
        audit_id: str,
        status_code: int,
        response_body: dict[str, Any],
    ) -> None:
        expires_at = datetime.now(UTC) + timedelta(seconds=self._ttl_seconds)
        try:
            async with self._engine.begin() as conn:
                await conn.execute(
                    _UPSERT_IDEMPOTENCY_SQL,
                    {
                        "agent_id": agent_id,
                        "idempotency_key": idempotency_key,
                        "args_hash": args_hash,
                        "audit_id": audit_id,
                        "status_code": status_code,
                        "response_json": json.dumps(response_body),
                        "expires_at": expires_at,
                    },
                )
        except SQLAlchemyError as exc:
            raise FailClosedError(
                "Failed to persist idempotency record; call denied (fail closed)"
            ) from exc


@dataclass(slots=True)
class _MemIdemEntry:
    args_hash: bytes
    audit_id: str
    status_code: int
    response_body: dict[str, Any]
    expires_at: datetime


class InMemoryIdempotencyStore:
    """Async-safe in-memory IdempotencyStore for unit tests and offline benchmarks."""

    def __init__(self, *, ttl_seconds: int = DEFAULT_IDEMPOTENCY_TTL_SECONDS) -> None:
        self._ttl_seconds = ttl_seconds
        self._entries: dict[tuple[str, str], _MemIdemEntry] = {}
        self._lock = asyncio.Lock()

    async def check_or_replay(
        self,
        *,
        agent_id: str,
        idempotency_key: str,
        args_hash: bytes,
    ) -> CachedIdempotentResponse | None:
        now = datetime.now(UTC)
        async with self._lock:
            entry = self._entries.get((agent_id, idempotency_key))
            if entry is None or entry.expires_at <= now:
                return None
            if not hmac.compare_digest(entry.args_hash, args_hash):
                raise IdempotencyConflictError(idempotency_key)
            return CachedIdempotentResponse(
                status_code=entry.status_code,
                response_body=dict(entry.response_body),
                audit_id=entry.audit_id,
            )

    async def save_response(
        self,
        *,
        agent_id: str,
        idempotency_key: str,
        args_hash: bytes,
        audit_id: str,
        status_code: int,
        response_body: dict[str, Any],
    ) -> None:
        expires_at = datetime.now(UTC) + timedelta(seconds=self._ttl_seconds)
        async with self._lock:
            self._entries.setdefault(
                (agent_id, idempotency_key),
                _MemIdemEntry(
                    args_hash=args_hash,
                    audit_id=audit_id,
                    status_code=status_code,
                    response_body=dict(response_body),
                    expires_at=expires_at,
                ),
            )
