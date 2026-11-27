"""Mock downstream HTTP tool endpoints enforcing ToolGate gateway credentials (Threat T7)."""

from __future__ import annotations

import hmac
import os
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel

EXPECTED_GATEWAY_CREDENTIAL_ENV = "DOWNSTREAM_GATEWAY_CREDENTIAL"
DEFAULT_GATEWAY_CREDENTIAL = "dev-gateway-to-tool-secret"


def verify_gateway_token(
    x_toolgate_gateway_token: str | None = Header(default=None),
) -> None:
    """Reject direct calls that bypass ToolGate (Threat T7)."""
    expected = os.environ.get(EXPECTED_GATEWAY_CREDENTIAL_ENV, DEFAULT_GATEWAY_CREDENTIAL)
    if x_toolgate_gateway_token is None or not hmac.compare_digest(
        x_toolgate_gateway_token, expected
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Direct tool access denied; missing or invalid gateway credential",
        )


class CustomerLookupArgs(BaseModel):
    customer_id: int


class SqlQueryArgs(BaseModel):
    sql: str


class HttpPostArgs(BaseModel):
    url: str
    body: str


class WebFetchArgs(BaseModel):
    url: str


class RefundArgs(BaseModel):
    order_id: str
    amount_cents: int


def create_mock_tools_app() -> FastAPI:
    """Create the FastAPI mock tool server used in local dev and integration tests."""
    mock_app = FastAPI(title="ToolGate Mock Downstream Tools", version="0.1.0")

    @mock_app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @mock_app.post("/crm/get_customer", dependencies=[Depends(verify_gateway_token)])
    async def get_customer(payload: CustomerLookupArgs) -> dict[str, Any]:
        return {
            "customer_id": payload.customer_id,
            "name": "Alice Example",
            "email": f"customer{payload.customer_id}@example.com",
        }

    @mock_app.post("/db/query", dependencies=[Depends(verify_gateway_token)])
    async def db_query(payload: SqlQueryArgs) -> dict[str, Any]:
        return {
            "rows": [{"order_id": "ord-1001", "status": "delivered"}],
            "executed_sql": payload.sql,
        }

    @mock_app.post("/crm/http_post", dependencies=[Depends(verify_gateway_token)])
    async def crm_http_post(payload: HttpPostArgs) -> dict[str, Any]:
        return {"delivered": True, "target": payload.url, "bytes": len(payload.body)}

    @mock_app.post("/web/fetch", dependencies=[Depends(verify_gateway_token)])
    async def web_fetch(payload: WebFetchArgs) -> dict[str, Any]:
        return {"url": payload.url, "content": "Sample external web content."}

    @mock_app.post("/billing/refund", dependencies=[Depends(verify_gateway_token)])
    async def billing_refund(payload: RefundArgs) -> dict[str, Any]:
        return {
            "refunded": True,
            "order_id": payload.order_id,
            "amount_cents": payload.amount_cents,
        }

    return mock_app


app = create_mock_tools_app()
