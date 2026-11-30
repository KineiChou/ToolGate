"""FastAPI application factory and fail-closed exception handlers."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from toolgate import __version__
from toolgate.api.deps import GatewayComponents, build_default_components
from toolgate.api.routes.audit import router as audit_router
from toolgate.api.routes.health import router as health_router
from toolgate.api.routes.proxy import router as proxy_router
from toolgate.config import GatewaySettings
from toolgate.exceptions import (
    AuthenticationError,
    BadRequestError,
    DownstreamToolError,
    FailClosedError,
    IdempotencyConflictError,
)
from toolgate.schemas import ErrorResponse


def _error_json(status_code: int, error: str, detail: str | None = None) -> JSONResponse:
    payload = ErrorResponse(error=error, detail=detail)
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(exclude_none=True),
    )


def create_app(
    *,
    settings: GatewaySettings | None = None,
    components: GatewayComponents | None = None,
) -> FastAPI:
    """Create and configure the ToolGate FastAPI reverse proxy."""
    resolved_settings = settings or GatewaySettings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        owns_components = components is None
        active_components = components or build_default_components(resolved_settings)
        app.state.components = active_components
        try:
            yield
        finally:
            if owns_components:
                await active_components.aclose()

    app = FastAPI(
        title="ToolGate API",
        version=__version__,
        description="Security gateway for LLM agent tool calls (fail closed).",
        lifespan=lifespan,
    )

    if components is not None:
        app.state.components = components

    @app.middleware("http")
    async def fail_closed_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        try:
            return await call_next(request)
        except Exception:
            return _error_json(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                error="fail_closed",
                detail="Unexpected gateway error; call denied (fail closed)",
            )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else None
        detail = (
            first.get("msg", "Invalid request") if isinstance(first, dict) else "Invalid request"
        )
        return _error_json(status.HTTP_400_BAD_REQUEST, error="bad_request", detail=str(detail))

    @app.exception_handler(BadRequestError)
    async def handle_bad_request(_request: Request, exc: BadRequestError) -> JSONResponse:
        return _error_json(status.HTTP_400_BAD_REQUEST, error="bad_request", detail=exc.detail)

    @app.exception_handler(AuthenticationError)
    async def handle_auth_error(_request: Request, exc: AuthenticationError) -> JSONResponse:
        return _error_json(status.HTTP_401_UNAUTHORIZED, error="unauthorized", detail=exc.detail)

    @app.exception_handler(IdempotencyConflictError)
    async def handle_idempotency_conflict(
        _request: Request,
        exc: IdempotencyConflictError,
    ) -> JSONResponse:
        return _error_json(
            status.HTTP_409_CONFLICT,
            error="idempotency_conflict",
            detail=exc.detail,
        )

    @app.exception_handler(DownstreamToolError)
    async def handle_downstream_error(
        _request: Request,
        exc: DownstreamToolError,
    ) -> JSONResponse:
        return _error_json(status.HTTP_502_BAD_GATEWAY, error="tool_error", detail=exc.detail)

    @app.exception_handler(FailClosedError)
    async def handle_fail_closed(_request: Request, exc: FailClosedError) -> JSONResponse:
        return _error_json(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            error="fail_closed",
            detail=exc.detail,
        )

    app.include_router(health_router)
    app.include_router(proxy_router)
    app.include_router(audit_router)
    return app
