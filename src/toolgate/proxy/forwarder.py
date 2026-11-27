"""Async HTTP reverse-proxy client for invoking registered downstream tools."""

from __future__ import annotations

from typing import Any

import httpx

from toolgate.auth.keystore import AgentPrincipal
from toolgate.exceptions import DownstreamToolError
from toolgate.proxy.registry import HttpMethod, ToolDefinition

GATEWAY_TOKEN_HEADER = "X-ToolGate-Gateway-Token"  # noqa: S105
AUDIT_ID_HEADER = "X-ToolGate-Audit-Id"
AGENT_ID_HEADER = "X-ToolGate-Agent-Id"
AGENT_ROLE_HEADER = "X-ToolGate-Agent-Role"
SESSION_ID_HEADER = "X-Session-Id"
IDEMPOTENCY_KEY_HEADER = "Idempotency-Key"


class HttpToolForwarder:
    """Forwards allowed tool calls to downstream HTTP services with gateway credentials."""

    def __init__(
        self,
        *,
        gateway_credential: str,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._gateway_credential = gateway_credential
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(follow_redirects=False)

    async def aclose(self) -> None:
        """Close the underlying AsyncClient if owned by this forwarder."""
        if self._owns_client:
            await self._client.aclose()

    async def forward(
        self,
        tool: ToolDefinition,
        args: dict[str, Any],
        *,
        principal: AgentPrincipal,
        session_id: str,
        audit_id: str,
        idempotency_key: str | None = None,
    ) -> Any:
        """Execute an HTTP request against the downstream tool endpoint."""
        headers: dict[str, str] = {
            GATEWAY_TOKEN_HEADER: self._gateway_credential,
            AUDIT_ID_HEADER: audit_id,
            AGENT_ID_HEADER: principal.agent_id,
            AGENT_ROLE_HEADER: principal.role,
            SESSION_ID_HEADER: session_id,
        }
        if idempotency_key is not None:
            headers[IDEMPOTENCY_KEY_HEADER] = idempotency_key

        timeout_seconds = tool.timeout_ms / 1000.0

        try:
            if tool.method == HttpMethod.GET:
                response = await self._client.request(
                    method=tool.method.value,
                    url=tool.upstream_url,
                    params=args,
                    headers=headers,
                    timeout=timeout_seconds,
                    follow_redirects=False,
                )
            else:
                response = await self._client.request(
                    method=tool.method.value,
                    url=tool.upstream_url,
                    json=args,
                    headers=headers,
                    timeout=timeout_seconds,
                    follow_redirects=False,
                )
        except httpx.TimeoutException as exc:
            raise DownstreamToolError(
                f"Downstream tool '{tool.qualified_name}' timed out after {tool.timeout_ms}ms"
            ) from exc
        except httpx.HTTPError as exc:
            raise DownstreamToolError(
                f"Failed to reach downstream tool '{tool.qualified_name}'"
            ) from exc

        if 300 <= response.status_code < 400:
            raise DownstreamToolError(
                f"Downstream tool '{tool.qualified_name}' attempted an HTTP redirect "
                f"({response.status_code}), which is blocked by gateway policy"
            )

        if response.status_code >= 400:
            raise DownstreamToolError(
                f"Downstream tool '{tool.qualified_name}' returned HTTP {response.status_code}"
            )

        content_type = response.headers.get("content-type", "")
        if "application/json" in content_type.lower():
            try:
                return response.json()
            except ValueError as exc:
                raise DownstreamToolError(
                    f"Downstream tool '{tool.qualified_name}' returned invalid JSON"
                ) from exc

        return response.text
