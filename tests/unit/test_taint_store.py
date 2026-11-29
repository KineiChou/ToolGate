"""Unit tests for PostgreSQL and in-memory session taint stores."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, cast

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.exceptions import FailClosedError
from toolgate.state import InMemorySessionTaintStore, PostgresSessionTaintStore

pytestmark = pytest.mark.unit


class _FakeScalarResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar_one_or_none(self) -> Any:
        return self._value


class _FakeConn:
    def __init__(self, handler: Any) -> None:
        self._handler = handler

    async def execute(self, stmt: Any, params: dict[str, Any]) -> _FakeScalarResult:
        return _FakeScalarResult(self._handler(str(stmt), params))


class _FakeEngine:
    def __init__(self, handler: Any) -> None:
        self._handler = handler

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[_FakeConn]:
        yield _FakeConn(self._handler)

    @asynccontextmanager
    async def begin(self) -> AsyncIterator[_FakeConn]:
        yield _FakeConn(self._handler)


async def test_in_memory_session_taint_store_unions_and_sorts_labels() -> None:
    store = InMemorySessionTaintStore()
    assert await store.get_taint("s-1") == []
    assert await store.add_taint("s-1", ["untrusted_web", "pii"]) == ["pii", "untrusted_web"]
    assert await store.add_taint("s-1", ["pii", "secret"]) == ["pii", "secret", "untrusted_web"]


async def test_postgres_session_taint_store_reads_appends_and_fails_closed() -> None:
    state: dict[str, set[str]] = {"s-db": {"pii"}}

    def handler(sql: str, params: dict[str, Any]) -> Any:
        sid = params["session_id"]
        if "UPDATE agent_sessions" in sql:
            bucket = state.setdefault(sid, set())
            bucket.update(params["new_labels"])
            return sorted(bucket)
        return sorted(state.get(sid, set()))

    store = PostgresSessionTaintStore(cast(AsyncEngine, _FakeEngine(handler)))
    assert await store.get_taint("s-db") == ["pii"]
    assert await store.add_taint("s-db", []) == ["pii"]
    assert await store.add_taint("s-db", ["untrusted_web"]) == ["pii", "untrusted_web"]

    def broken(_sql: str, _params: dict[str, Any]) -> Any:
        raise OperationalError("SELECT ...", {}, Exception("db down"))

    broken_store = PostgresSessionTaintStore(cast(AsyncEngine, _FakeEngine(broken)))
    with pytest.raises(FailClosedError):
        await broken_store.get_taint("s-db")
    with pytest.raises(FailClosedError):
        await broken_store.add_taint("s-db", ["pii"])
