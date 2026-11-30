"""Dependency container and FastAPI request dependency helpers."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import cast

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.audit import AuditStore, InMemoryAuditStore, PostgresAuditStore
from toolgate.auth import (
    Authenticator,
    PostgresApiKeyAuthenticator,
    PostgresSessionBindingStore,
    SessionBindingStore,
)
from toolgate.config import GatewaySettings
from toolgate.db import check_db_ready, create_db_engine
from toolgate.guards import ArgumentGuardRunner
from toolgate.policy import OpaSidecarEvaluator, PolicyEvaluator
from toolgate.proxy import HttpToolForwarder, PostgresToolStore, ToolStore
from toolgate.scanners import PayloadScanner
from toolgate.state import (
    IdempotencyStore,
    InMemoryIdempotencyStore,
    InMemoryQuotaStore,
    InMemorySessionTaintStore,
    PostgresIdempotencyStore,
    PostgresQuotaStore,
    PostgresSessionTaintStore,
    QuotaStore,
    SessionTaintStore,
)


@dataclass(slots=True)
class GatewayComponents:
    """Assembled runtime components for the ToolGate HTTP proxy."""

    settings: GatewaySettings
    authenticator: Authenticator
    session_bindings: SessionBindingStore
    tool_store: ToolStore
    policy_evaluator: PolicyEvaluator
    forwarder: HttpToolForwarder
    guard_runner: ArgumentGuardRunner = field(default_factory=ArgumentGuardRunner)
    scanner: PayloadScanner = field(default_factory=PayloadScanner)
    taint_store: SessionTaintStore = field(default_factory=InMemorySessionTaintStore)
    quota_store: QuotaStore = field(default_factory=InMemoryQuotaStore)
    idempotency_store: IdempotencyStore = field(default_factory=InMemoryIdempotencyStore)
    audit_store: AuditStore = field(default_factory=InMemoryAuditStore)
    db_engine: AsyncEngine | None = None
    audit_db_engine: AsyncEngine | None = None
    db_ready_probe: Callable[[], Awaitable[bool]] | None = None

    async def check_ready(self) -> bool:
        """Verify PostgreSQL and policy backend readiness."""
        if self.db_ready_probe is not None:
            if not await self.db_ready_probe():
                return False
        elif self.db_engine is not None and not await check_db_ready(self.db_engine):
            return False

        return await self.policy_evaluator.check_ready()

    async def aclose(self) -> None:
        """Release owned HTTP clients and PostgreSQL connection pool resources."""
        await self.forwarder.aclose()
        if isinstance(self.policy_evaluator, OpaSidecarEvaluator):
            await self.policy_evaluator.aclose()
        if self.db_engine is not None:
            await self.db_engine.dispose()
        if self.audit_db_engine is not None:
            await self.audit_db_engine.dispose()


def build_default_components(settings: GatewaySettings) -> GatewayComponents:
    """Construct PostgreSQL + OPA sidecar GatewayComponents from runtime settings."""
    engine = create_db_engine(
        settings.database_url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
    )
    audit_engine = create_db_engine(
        settings.audit_database_url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
    )
    return GatewayComponents(
        settings=settings,
        authenticator=PostgresApiKeyAuthenticator(engine),
        session_bindings=PostgresSessionBindingStore(engine),
        tool_store=PostgresToolStore(engine),
        policy_evaluator=OpaSidecarEvaluator(
            opa_url=settings.opa_url,
            policy_version=settings.policy_version,
            timeout_ms=settings.opa_timeout_ms,
        ),
        forwarder=HttpToolForwarder(
            gateway_credential=settings.downstream_gateway_credential,
        ),
        taint_store=PostgresSessionTaintStore(engine),
        quota_store=PostgresQuotaStore(
            engine,
            max_calls_per_minute=settings.max_calls_per_minute,
            max_high_risk_calls=settings.max_high_risk_calls_per_session,
        ),
        idempotency_store=PostgresIdempotencyStore(engine),
        audit_store=PostgresAuditStore(writer_engine=engine, reader_engine=audit_engine),
        db_engine=engine,
        audit_db_engine=audit_engine,
    )


def get_components(request: Request) -> GatewayComponents:
    """Retrieve GatewayComponents from FastAPI app.state."""
    return cast(GatewayComponents, request.app.state.components)
