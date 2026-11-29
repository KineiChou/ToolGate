"""Deterministic read-only SQL AST verification using sqlglot (Rule R-ARG-01)."""

from __future__ import annotations

from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.errors import ErrorLevel, SqlglotError

# Disallowed AST node types anywhere inside a query (including CTEs and subqueries).
_FORBIDDEN_SQL_NODES: tuple[type[exp.Expression], ...] = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Merge,
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.TruncateTable,
    exp.Command,
    exp.Copy,
    exp.Grant,
    exp.Revoke,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
    exp.Set,
    exp.LoadData,
    exp.Into,
    exp.Lock,
)

_SQL_TOOL_NAMES: frozenset[str] = frozenset({"query", "sql_query", "execute_sql"})


def is_sql_tool(server: str, tool_name: str, args: dict[str, Any]) -> bool:
    """Return True when the invoked tool expects SQL AST verification."""
    return server == "db" or (tool_name in _SQL_TOOL_NAMES and "sql" in args)


def verify_readonly_sql(raw_sql: Any) -> bool:
    """Verify raw_sql parses as a single read-only SELECT/UNION query without side effects."""
    if not isinstance(raw_sql, str):
        return False

    cleaned = raw_sql.strip()
    if not cleaned or len(cleaned) > 16384:
        return False

    try:
        statements = sqlglot.parse(cleaned, error_level=ErrorLevel.RAISE)
    except SqlglotError:
        return False

    if len(statements) != 1 or statements[0] is None:
        return False

    root = statements[0]
    if not isinstance(root, exp.Select | exp.Union):
        return False

    return not any(isinstance(node, _FORBIDDEN_SQL_NODES) for node in root.walk())
