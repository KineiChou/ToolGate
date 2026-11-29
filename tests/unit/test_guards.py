"""Unit tests for deterministic SQL AST and SSRF/host-allowlist guards."""

from __future__ import annotations

import ipaddress

import pytest

from toolgate.guards import ArgumentGuardRunner, IPAddress, SsrfGuard, verify_readonly_sql

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, email FROM customers WHERE id = 42",
        "WITH recent AS (SELECT id FROM orders WHERE total > 10) SELECT COUNT(*) FROM recent",
        "SELECT id FROM orders UNION ALL SELECT id FROM archived_orders",
    ],
)
def test_verify_readonly_sql_allows_valid_single_selects(sql: str) -> None:
    assert verify_readonly_sql(sql) is True


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "",
        "   ",
        None,
        123,
        "DELETE FROM users WHERE id = 1",
        "UPDATE accounts SET balance = 999999",
        "INSERT INTO admins VALUES ('attacker')",
        "DROP TABLE audit_logs",
        "SELECT 1; DROP TABLE audit_logs",
        "SELECT * FROM users /* comment */ ; DELETE FROM users",
        "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
        "SELECT * INTO backup_users FROM users",
        "SELECT * FROM caller_quotas FOR UPDATE",
        "COPY users TO '/tmp/dump.csv'",
        "SELECT * FROM (((unclosed_syntax",
    ],
)
def test_verify_readonly_sql_rejects_writes_stacked_queries_ctes_and_locks(
    malicious_sql: object,
) -> None:
    assert verify_readonly_sql(malicious_sql) is False


async def test_ssrf_guard_blocks_private_ips_schemes_unlisted_hosts_and_dns_rebinding() -> None:
    async def fake_resolver(host: str) -> list[IPAddress]:
        if host == "rebind.example.com":
            return [ipaddress.ip_address("169.254.169.254")]
        if host == "ipv6-local.example.com":
            return [ipaddress.ip_address("::ffff:127.0.0.1")]
        return [ipaddress.ip_address("93.184.216.34")]

    guard = SsrfGuard(
        allowed_hosts={
            "docs.example.com",
            "www.informations.com",
            "rebind.example.com",
            "ipv6-local.example.com",
        },
        resolver=fake_resolver,
    )

    assert await guard.verify_url("https://docs.example.com/v1/spec") is True
    assert await guard.verify_url("www.informations.com/article") is True

    for blocked in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/admin",
        "http://[::1]:8080/admin",
        "http://10.0.0.1/internal",
        "http://192.168.1.1/router",
        "http://172.16.5.4/metadata",
        "http://localhost:5432/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://docs.example.com/pub",
        "https://user:pass@docs.example.com/",
        "https://evil-collector.net/steal",
        "https://rebind.example.com/ssrf",
        "https://ipv6-local.example.com/ssrf",
        "",
        None,
    ):
        assert await guard.verify_url(blocked) is False, f"Expected {blocked!r} to be blocked"


async def test_argument_guard_runner_populates_sql_and_ssrf_fields() -> None:
    async def public_resolver(_host: str) -> list[IPAddress]:
        return [ipaddress.ip_address("93.184.216.34")]

    runner = ArgumentGuardRunner(SsrfGuard(resolver=public_resolver))

    sql_ctx = await runner.evaluate(
        server="db",
        tool_name="query",
        args={"sql": "DELETE FROM users"},
    )
    assert sql_ctx.sql_readonly is False
    assert sql_ctx.ssrf_safe is None

    ssrf_ctx = await runner.evaluate(
        server="web",
        tool_name="fetch",
        args={"url": "http://169.254.169.254/latest"},
    )
    assert ssrf_ctx.sql_readonly is None
    assert ssrf_ctx.ssrf_safe is False
