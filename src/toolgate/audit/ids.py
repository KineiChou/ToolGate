"""Gateway-generated UUIDv7 identifiers for audit correlation."""

from __future__ import annotations

import uuid_utils


def generate_audit_id() -> str:
    """Return a monotonically ordered UUIDv7 string."""
    return str(uuid_utils.uuid7())
