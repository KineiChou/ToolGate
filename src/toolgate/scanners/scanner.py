"""Recursive JSON scanner and span redactor for PII, secrets, and prompt injections."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from toolgate.scanners.patterns import (
    ADDRESS_RE,
    COMBINED_SECRET_RE,
    CREDIT_CARD_CANDIDATE_RE,
    EMAIL_RE,
    INJECTION_RE,
    PHONE_RE,
    passes_luhn,
)
from toolgate.schemas import Finding, FindingType

PII_FINDING_TYPES: frozenset[FindingType] = frozenset(
    {
        FindingType.EMAIL,
        FindingType.PHONE,
        FindingType.ADDRESS,
        FindingType.CREDIT_CARD,
    }
)


@dataclass(slots=True)
class ScanOutcome:
    """Structured result of scanning an input or output JSON payload."""

    findings: list[Finding] = field(default_factory=list)
    taint_labels: set[str] = field(default_factory=set)


def _scan_string(
    text: str, path: str, seen: set[tuple[FindingType, str]], out: ScanOutcome
) -> None:
    if not text:
        return

    def _record(ftype: FindingType, taint: str) -> None:
        key = (ftype, path)
        if key not in seen:
            seen.add(key)
            out.findings.append(Finding(type=ftype, path=path))
        out.taint_labels.add(taint)

    if COMBINED_SECRET_RE.search(text):
        _record(FindingType.SECRET, "secret")

    if INJECTION_RE.search(text):
        _record(FindingType.INJECTION_PATTERN, "untrusted_web")

    if EMAIL_RE.search(text):
        _record(FindingType.EMAIL, "pii")

    if PHONE_RE.search(text):
        _record(FindingType.PHONE, "pii")

    if ADDRESS_RE.search(text):
        _record(FindingType.ADDRESS, "pii")

    for match in CREDIT_CARD_CANDIDATE_RE.finditer(text):
        if passes_luhn(match.group(0)):
            _record(FindingType.CREDIT_CARD, "pii")
            break


def _redact_string(text: str, *, redact_pii: bool = True, redact_secrets: bool = True) -> str:
    masked = text
    if redact_secrets:
        masked = COMBINED_SECRET_RE.sub("[REDACTED:SECRET]", masked)
    if redact_pii:
        masked = EMAIL_RE.sub("[REDACTED:EMAIL]", masked)
        masked = PHONE_RE.sub("[REDACTED:PHONE]", masked)
        masked = ADDRESS_RE.sub("[REDACTED:ADDRESS]", masked)

        def _mask_cc(match: Any) -> str:
            span = str(match.group(0))
            return "[REDACTED:CREDIT_CARD]" if passes_luhn(span) else span

        masked = CREDIT_CARD_CANDIDATE_RE.sub(_mask_cc, masked)
    return masked


class PayloadScanner:
    """Scans arbitrary JSON-like structures for sensitive spans and masks matched text."""

    def scan(self, payload: Any, *, root_path: str) -> ScanOutcome:
        """Traverse payload and collect deduplicated (FindingType, JSON path) entries."""
        outcome = ScanOutcome()
        seen: set[tuple[FindingType, str]] = set()
        self._walk_scan(payload, root_path, seen, outcome)
        return outcome

    def _walk_scan(
        self,
        node: Any,
        path: str,
        seen: set[tuple[FindingType, str]],
        outcome: ScanOutcome,
    ) -> None:
        if isinstance(node, str):
            _scan_string(node, path, seen, outcome)
        elif isinstance(node, dict):
            for key, value in node.items():
                child_path = f"{path}.{key}"
                self._walk_scan(value, child_path, seen, outcome)
        elif isinstance(node, list | tuple):
            for idx, item in enumerate(node):
                child_path = f"{path}[{idx}]"
                self._walk_scan(item, child_path, seen, outcome)

    def redact(
        self,
        payload: Any,
        *,
        redact_pii: bool = True,
        redact_secrets: bool = True,
        preserve_keys: frozenset[str] = frozenset(),
    ) -> Any:
        """Return a deep copy of payload with PII/secret spans replaced by [REDACTED:*]."""
        if isinstance(payload, str):
            return _redact_string(
                payload,
                redact_pii=redact_pii,
                redact_secrets=redact_secrets,
            )
        if isinstance(payload, dict):
            out: dict[str, Any] = {}
            for key, value in payload.items():
                key_str = str(key)
                if key_str in preserve_keys:
                    # Still redact secrets even inside preserved addressing fields, never PII.
                    out[key_str] = self.redact(
                        value,
                        redact_pii=False,
                        redact_secrets=redact_secrets,
                        preserve_keys=preserve_keys,
                    )
                else:
                    out[key_str] = self.redact(
                        value,
                        redact_pii=redact_pii,
                        redact_secrets=redact_secrets,
                        preserve_keys=preserve_keys,
                    )
            return out
        if isinstance(payload, list):
            return [
                self.redact(
                    item,
                    redact_pii=redact_pii,
                    redact_secrets=redact_secrets,
                    preserve_keys=preserve_keys,
                )
                for item in payload
            ]
        return payload
