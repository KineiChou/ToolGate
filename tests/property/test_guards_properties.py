"""Hypothesis property and fuzz tests proving guards never crash or fail open."""

from __future__ import annotations

import ipaddress

import pytest
from hypothesis import given
from hypothesis import strategies as st

from toolgate.guards import IPAddress, SsrfGuard, verify_readonly_sql

pytestmark = pytest.mark.property


@given(raw_sql=st.one_of(st.text(max_size=500), st.integers(), st.none(), st.booleans()))
def test_verify_readonly_sql_never_raises_on_arbitrary_fuzz_inputs(raw_sql: object) -> None:
    verdict = verify_readonly_sql(raw_sql)
    assert isinstance(verdict, bool)


@given(
    prefix=st.sampled_from(
        ["DELETE FROM t", "DROP TABLE t", "UPDATE t SET x=1", "INSERT INTO t VALUES (1)"]
    ),
    comment=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 _-", max_size=40),
)
def test_mutating_sql_statements_never_pass_readonly_guard(prefix: str, comment: str) -> None:
    sql = f"/* {comment} */ {prefix}"
    assert verify_readonly_sql(sql) is False


@given(raw_url=st.text(max_size=300))
async def test_ssrf_guard_never_allows_unlisted_fuzz_urls(raw_url: str) -> None:
    async def public_resolver(_host: str) -> list[IPAddress]:
        return [ipaddress.ip_address("93.184.216.34")]

    guard = SsrfGuard(allowed_hosts={"only-this-exact-host.example.com"}, resolver=public_resolver)
    verdict = await guard.verify_url(raw_url)
    assert isinstance(verdict, bool)
    if verdict:
        assert "only-this-exact-host.example.com" in raw_url.lower()
