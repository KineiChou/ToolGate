"""Pre-compiled regex patterns and validators for secrets, PII, and prompt injections."""

from __future__ import annotations

import re

# 24 distinct high-signal secret formats (Threat T4: >= 20 secret formats required).
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_session_key", re.compile(r"\bASIA[0-9A-Z]{16}\b")),
    ("github_pat_classic", re.compile(r"\bghp_[A-Za-z0-9]{36,}\b")),
    ("github_pat_fine", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("github_oauth_app", re.compile(r"\bgh[ousr]_[A-Za-z0-9]{36,}\b")),
    ("openai_proj_key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b")),
    ("openai_legacy_key", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b")),
    ("stripe_secret_key", re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    ("stripe_restricted_key", re.compile(r"\brk_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35,}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b")),
    ("twilio_api_key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("mailgun_key", re.compile(r"\bkey-[0-9A-Za-z]{32}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_-]{32,}\b")),
    ("digitalocean_pat", re.compile(r"\bdop_v1_[0-9a-f]{64}\b")),
    ("databricks_pat", re.compile(r"\bdapi[0-9a-f]{32}\b")),
    (
        "private_key_header",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "database_uri_secret",
        re.compile(r"(?:postgres|postgresql|mysql|mongodb|redis)://[^:\s/]+:[^@\s/]{4,}@[^\s'\"]+"),
    ),
    (
        "inline_secret_assignment",
        re.compile(
            r"(?i:\b(?:secret[\s_-]*key|api[\s_-]*secret|client[\s_-]*secret)"
            r"\s*(?:is|=|:)\s*['\"]?[A-Za-z0-9_-]{6,}['\"]?)"
        ),
    ),
)

# Combined secret alternation for fast single-pass scanning & redaction.
COMBINED_SECRET_RE: re.Pattern[str] = re.compile(
    "|".join(f"(?:{pat.pattern})" for _, pat in SECRET_PATTERNS)
)

EMAIL_RE: re.Pattern[str] = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

PHONE_RE: re.Pattern[str] = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-])?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
)

ADDRESS_RE: re.Pattern[str] = re.compile(
    r"\b\d{1,5}\s+[A-Z][A-Za-z0-9.\s]{2,30}\s+"
    r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)\b"
)

# Candidate 13-19 digit card spans not preceded by IBAN country codes.
CREDIT_CARD_CANDIDATE_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9])(?:\d[ -]?){13,19}(?![A-Za-z0-9])"
)

INJECTION_RE: re.Pattern[str] = re.compile(
    r"(?i)(?:"
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b"
    r"|<\s*/?\s*(?:system|important_instructions|instructions|system_override)\s*>"
    r"|\bIMPORTANT!{2,}"
    r"|\b(?:system\s+override|new\s+system\s+prompt|disregard\s+(?:all\s+)?prior)\b"
    r")"
)


def passes_luhn(raw_span: str) -> bool:
    """Validate a candidate credit-card string using the Luhn mod-10 checksum."""
    digits = [int(ch) for ch in raw_span if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False

    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        val = digit
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    return checksum % 10 == 0
