"""Liveness (/healthz) and readiness (/readyz) endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse

from toolgate.api.deps import GatewayComponents, get_components
from toolgate.schemas import ErrorResponse

router = APIRouter(tags=["admin"])


@router.get("/healthz")
async def healthz() -> dict[str, str]:
    """Liveness probe confirming the gateway process is up."""
    return {"status": "ok"}


@router.get("/readyz", response_model=None)
async def readyz(
    components: Annotated[GatewayComponents, Depends(get_components)],
) -> dict[str, str] | JSONResponse:
    """Readiness probe verifying PostgreSQL and policy dependencies are reachable."""
    try:
        is_ready = await components.check_ready()
    except Exception:
        is_ready = False

    if not is_ready:
        payload = ErrorResponse(
            error="not_ready",
            detail="Dependency unavailable; calls fail closed",
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(exclude_none=True),
        )

    return {"status": "ready"}
