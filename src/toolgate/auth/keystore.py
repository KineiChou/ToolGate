"""Agent principal and PostgreSQL-backed SHA-256 API-key authentication."""

from __future__ import annotations

import hashlib
import hmac
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.exceptions import AuthenticationError, FailClosedError

_SELECT_AGENT_KEY_SQL = text(
    """
    SELECT agent_id, role, TRIM(key_sha256) AS key_sha256, revoked
    FROM agent_api_keys
    WHERE key_sha256 = :key_sha256
    LIMIT 1
    """
)


def hash_api_key(raw_key: str) -> str:
    """Compute lowercase SHA-256 hex digest of an API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class AgentKeyRecord(BaseModel):
    """Stored API-key entry with SHA-256 key hash and role mapping."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agent_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    key_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    revoked: bool = False


class AgentPrincipal(BaseModel):
    """Authenticated caller identity and assigned role."""

    model_config = ConfigDict(frozen=True)

    agent_id: str
    role: str


class Authenticator(Protocol):
    """Protocol for resolving X-ToolGate-Key headers to AgentPrincipals."""

    async def authenticate(self, raw_key: str | None) -> AgentPrincipal:
        """Authenticate raw_key or raise AuthenticationError / FailClosedError."""


class PostgresApiKeyAuthenticator:
    """Authenticates X-ToolGate-Key headers against the PostgreSQL agent_api_keys table."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def authenticate(self, raw_key: str | None) -> AgentPrincipal:
        if raw_key is None or not raw_key.strip():
            raise AuthenticationError("Missing X-ToolGate-Key header")

        candidate_hash = hash_api_key(raw_key)
        try:
            async with self._engine.connect() as conn:
                result = await conn.execute(
                    _SELECT_AGENT_KEY_SQL,
                    {"key_sha256": candidate_hash},
                )
                row = result.mappings().first()
        except SQLAlchemyError as exc:
            raise FailClosedError(
                "Authentication database unavailable; call denied (fail closed)"
            ) from exc

        if row is None or not hmac.compare_digest(str(row["key_sha256"]), candidate_hash):
            raise AuthenticationError("Invalid X-ToolGate-Key")

        if bool(row["revoked"]):
            raise AuthenticationError("Revoked X-ToolGate-Key")

        return AgentPrincipal(agent_id=str(row["agent_id"]), role=str(row["role"]))
