"""Canonical JSON serialization and HMAC-SHA256 hashing for privacy-safe audit/idempotency."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def compute_args_hash(args: dict[str, Any], *, secret: str) -> bytes:
    """Compute a deterministic 32-byte HMAC-SHA256 digest over canonicalized JSON args."""
    canonical = json.dumps(
        args,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).digest()
