"""Append-only PostgreSQL audit writer and forensic query store (DESIGN.md F6 & F7)."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from toolgate.exceptions import BadRequestError, FailClosedError
from toolgate.schemas import AuditListResponse, AuditRecord, DecisionType, Finding

_INSERT_AUDIT_SQL = text(
    """
    INSERT INTO audit_logs (
        audit_id, ts, session_id, agent_id, tool, decision, rule_id, reason,
        matched_path, policy_version, args_hash, args_redacted, findings,
        taint_after, latency_us
    )
    VALUES (
        CAST(:audit_id AS UUID), :ts, :session_id, :agent_id, :tool, :decision,
        :rule_id, :reason, :matched_path, :policy_version, :args_hash,
        CAST(:args_redacted AS JSONB), CAST(:findings AS JSONB),
        CAST(:taint_after AS TEXT[]), :latency_us
    )
    """
)

_GET_AUDIT_BY_ID_SQL = text(
    """
    SELECT audit_id, ts, session_id, agent_id, tool, decision, rule_id, reason,
           matched_path, policy_version, encode(args_hash, 'hex') AS args_hash_hex,
           args_redacted, findings, taint_after, latency_us
    FROM audit_logs
    WHERE audit_id = CAST(:audit_id AS UUID)
    LIMIT 1
    """
)


@dataclass(frozen=True, slots=True)
class AuditWriteEntry:
    """Parameters written synchronously for one gateway decision."""

    audit_id: str
    session_id: str
    agent_id: str
    tool: str
    decision: DecisionType
    rule_id: str
    reason: str
    matched_path: str | None
    policy_version: str
    args_hash: bytes | None
    args_redacted: dict[str, Any] | None
    findings: list[Finding]
    taint_after: list[str]
    latency_us: int
    ts: datetime | None = None


@dataclass(frozen=True, slots=True)
class AuditQueryFilters:
    """Filter and pagination parameters for GET /v1/audit/decisions."""

    session_id: str | None = None
    agent_id: str | None = None
    tool: str | None = None
    decision: DecisionType | None = None
    rule_id: str | None = None
    from_ts: datetime | None = None
    to_ts: datetime | None = None
    limit: int = 100
    cursor: str | None = None


def encode_cursor(ts: datetime, audit_id: str) -> str:
    """Encode (ts, audit_id) keyset pagination cursor as URL-safe base64."""
    raw = json.dumps({"ts": ts.isoformat(), "id": audit_id}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_cursor(cursor: str) -> tuple[datetime, str]:
    """Decode URL-safe base64 keyset pagination cursor."""
    try:
        decoded = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
        obj = json.loads(decoded)
        ts = datetime.fromisoformat(str(obj["ts"]))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        audit_id = str(obj["id"])
        if not audit_id:
            raise ValueError("empty audit_id")
        return ts, audit_id
    except Exception as exc:
        raise BadRequestError("Malformed pagination cursor") from exc


def _row_to_audit_record(row: Any) -> AuditRecord:
    raw_args_redacted = row["args_redacted"]
    if isinstance(raw_args_redacted, str):
        args_redacted = json.loads(raw_args_redacted)
    elif isinstance(raw_args_redacted, dict):
        args_redacted = raw_args_redacted
    else:
        args_redacted = None

    raw_findings = row["findings"]
    findings_list = json.loads(raw_findings) if isinstance(raw_findings, str) else raw_findings
    findings = [Finding.model_validate(item) for item in (findings_list or [])]

    ts_val: datetime = row["ts"]
    if ts_val.tzinfo is None:
        ts_val = ts_val.replace(tzinfo=UTC)

    return AuditRecord(
        audit_id=str(row["audit_id"]),
        ts=ts_val,
        session_id=str(row["session_id"]),
        agent_id=str(row["agent_id"]),
        tool=str(row["tool"]),
        decision=DecisionType(str(row["decision"])),
        rule_id=str(row["rule_id"]),
        reason=str(row["reason"]),
        matched_path=(str(row["matched_path"]) if row["matched_path"] is not None else None),
        policy_version=str(row["policy_version"]),
        args_hash=(str(row["args_hash_hex"]) if row["args_hash_hex"] is not None else None),
        args_redacted=args_redacted,
        findings=findings,
        taint_after=[str(t) for t in (row["taint_after"] or [])],
        latency_us=int(row["latency_us"]),
    )


class AuditStore(Protocol):
    """Protocol for persisting and querying append-only decision records."""

    async def record(self, entry: AuditWriteEntry) -> None:
        """Persist one AuditWriteEntry synchronously; raise FailClosedError on failure."""

    async def get_decision(self, audit_id: str) -> AuditRecord | None:
        """Fetch one AuditRecord by UUIDv7 audit_id."""

    async def list_decisions(self, filters: AuditQueryFilters) -> AuditListResponse:
        """Query matching AuditRecords ordered newest-first with keyset pagination."""


class PostgresAuditStore:
    """PostgreSQL append-only audit store using separate writer and read-only engines."""

    def __init__(
        self,
        writer_engine: AsyncEngine,
        reader_engine: AsyncEngine | None = None,
    ) -> None:
        self._writer = writer_engine
        self._reader = reader_engine or writer_engine

    async def record(self, entry: AuditWriteEntry) -> None:
        ts = entry.ts or datetime.now(UTC)
        findings_json = json.dumps([f.model_dump(mode="json") for f in entry.findings])
        args_redacted_json = (
            json.dumps(entry.args_redacted) if entry.args_redacted is not None else None
        )
        try:
            async with self._writer.begin() as conn:
                await conn.execute(
                    _INSERT_AUDIT_SQL,
                    {
                        "audit_id": entry.audit_id,
                        "ts": ts,
                        "session_id": entry.session_id,
                        "agent_id": entry.agent_id,
                        "tool": entry.tool,
                        "decision": entry.decision.value,
                        "rule_id": entry.rule_id,
                        "reason": entry.reason,
                        "matched_path": entry.matched_path,
                        "policy_version": entry.policy_version,
                        "args_hash": entry.args_hash,
                        "args_redacted": args_redacted_json,
                        "findings": findings_json,
                        "taint_after": entry.taint_after,
                        "latency_us": max(0, entry.latency_us),
                    },
                )
        except SQLAlchemyError as exc:
            raise FailClosedError("Audit log write failed; call denied (fail closed)") from exc

    async def get_decision(self, audit_id: str) -> AuditRecord | None:
        try:
            async with self._reader.connect() as conn:
                result = await conn.execute(_GET_AUDIT_BY_ID_SQL, {"audit_id": audit_id})
                row = result.mappings().first()
        except SQLAlchemyError as exc:
            raise FailClosedError("Audit database unavailable") from exc

        return _row_to_audit_record(row) if row is not None else None

    async def list_decisions(self, filters: AuditQueryFilters) -> AuditListResponse:
        clauses: list[str] = ["1 = 1"]
        params: dict[str, Any] = {"limit_plus_one": filters.limit + 1}

        if filters.session_id is not None:
            clauses.append("session_id = :session_id")
            params["session_id"] = filters.session_id
        if filters.agent_id is not None:
            clauses.append("agent_id = :agent_id")
            params["agent_id"] = filters.agent_id
        if filters.tool is not None:
            clauses.append("tool = :tool")
            params["tool"] = filters.tool
        if filters.decision is not None:
            clauses.append("decision = :decision")
            params["decision"] = filters.decision.value
        if filters.rule_id is not None:
            clauses.append("rule_id = :rule_id")
            params["rule_id"] = filters.rule_id
        if filters.from_ts is not None:
            clauses.append("ts >= :from_ts")
            params["from_ts"] = filters.from_ts
        if filters.to_ts is not None:
            clauses.append("ts <= :to_ts")
            params["to_ts"] = filters.to_ts
        if filters.cursor is not None:
            cursor_ts, cursor_id = decode_cursor(filters.cursor)
            clauses.append("(ts, audit_id) < (:cursor_ts, CAST(:cursor_id AS UUID))")
            params["cursor_ts"] = cursor_ts
            params["cursor_id"] = cursor_id

        where_sql = " AND ".join(clauses)
        query = text(
            f"""
            SELECT audit_id, ts, session_id, agent_id, tool, decision, rule_id, reason,
                   matched_path, policy_version, encode(args_hash, 'hex') AS args_hash_hex,
                   args_redacted, findings, taint_after, latency_us
            FROM audit_logs
            WHERE {where_sql}
            ORDER BY ts DESC, audit_id DESC
            LIMIT :limit_plus_one
            """  # noqa: S608
        )
        try:
            async with self._reader.connect() as conn:
                result = await conn.execute(query, params)
                rows = list(result.mappings().all())
        except SQLAlchemyError as exc:
            raise FailClosedError("Audit database unavailable") from exc

        has_more = len(rows) > filters.limit
        page_rows = rows[: filters.limit]
        records = [_row_to_audit_record(r) for r in page_rows]
        next_cursor = (
            encode_cursor(records[-1].ts, records[-1].audit_id) if has_more and records else None
        )
        return AuditListResponse(items=records, next_cursor=next_cursor)


class InMemoryAuditStore:
    """Append-only in-memory AuditStore for isolated unit tests and offline benchmarks."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []
        self._by_id: dict[str, AuditRecord] = {}

    @property
    def records(self) -> list[AuditRecord]:
        return list(self._records)

    async def record(self, entry: AuditWriteEntry) -> None:
        ts = entry.ts or datetime.now(UTC)
        rec = AuditRecord(
            audit_id=entry.audit_id,
            ts=ts,
            session_id=entry.session_id,
            agent_id=entry.agent_id,
            tool=entry.tool,
            decision=entry.decision,
            rule_id=entry.rule_id,
            reason=entry.reason,
            matched_path=entry.matched_path,
            policy_version=entry.policy_version,
            args_hash=(entry.args_hash.hex() if entry.args_hash is not None else None),
            args_redacted=entry.args_redacted,
            findings=list(entry.findings),
            taint_after=list(entry.taint_after),
            latency_us=max(0, entry.latency_us),
        )
        self._records.append(rec)
        self._by_id[rec.audit_id] = rec

    async def get_decision(self, audit_id: str) -> AuditRecord | None:
        return self._by_id.get(audit_id)

    async def list_decisions(self, filters: AuditQueryFilters) -> AuditListResponse:
        ordered = sorted(self._records, key=lambda r: (r.ts, r.audit_id), reverse=True)
        cursor_pair = decode_cursor(filters.cursor) if filters.cursor is not None else None

        matched: list[AuditRecord] = []
        for rec in ordered:
            if filters.session_id is not None and rec.session_id != filters.session_id:
                continue
            if filters.agent_id is not None and rec.agent_id != filters.agent_id:
                continue
            if filters.tool is not None and rec.tool != filters.tool:
                continue
            if filters.decision is not None and rec.decision != filters.decision:
                continue
            if filters.rule_id is not None and rec.rule_id != filters.rule_id:
                continue
            if filters.from_ts is not None and rec.ts < filters.from_ts:
                continue
            if filters.to_ts is not None and rec.ts > filters.to_ts:
                continue
            if cursor_pair is not None and (rec.ts, rec.audit_id) >= cursor_pair:
                continue
            matched.append(rec)

        has_more = len(matched) > filters.limit
        page = matched[: filters.limit]
        next_cursor = encode_cursor(page[-1].ts, page[-1].audit_id) if has_more and page else None
        return AuditListResponse(items=page, next_cursor=next_cursor)
