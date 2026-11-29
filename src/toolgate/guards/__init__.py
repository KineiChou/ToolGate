"""Deterministic argument guards (sqlglot read-only SQL AST, SSRF IP/host checks)."""

from __future__ import annotations

from typing import Any

from toolgate.guards.sql import is_sql_tool, verify_readonly_sql
from toolgate.guards.ssrf import (
    DEFAULT_ALLOWED_HOSTS,
    IPAddress,
    IpResolver,
    SsrfGuard,
    default_dns_resolver,
    is_public_ip,
    is_url_tool,
)
from toolgate.policy import PolicyGuardsContext


class ArgumentGuardRunner:
    """Runs applicable deterministic AST and SSRF guards for an incoming tool invocation."""

    def __init__(self, ssrf_guard: SsrfGuard | None = None) -> None:
        self._ssrf_guard = ssrf_guard or SsrfGuard()

    async def evaluate(
        self,
        *,
        server: str,
        tool_name: str,
        args: dict[str, Any],
    ) -> PolicyGuardsContext:
        sql_verdict: bool | None = None
        ssrf_verdict: bool | None = None

        if is_sql_tool(server, tool_name, args):
            sql_verdict = verify_readonly_sql(args.get("sql"))

        if is_url_tool(server, tool_name, args):
            ssrf_verdict = await self._ssrf_guard.verify_url(args.get("url"))

        return PolicyGuardsContext(sql_readonly=sql_verdict, ssrf_safe=ssrf_verdict)


__all__ = [
    "DEFAULT_ALLOWED_HOSTS",
    "ArgumentGuardRunner",
    "IPAddress",
    "IpResolver",
    "SsrfGuard",
    "default_dns_resolver",
    "is_public_ip",
    "is_sql_tool",
    "is_url_tool",
    "verify_readonly_sql",
]
