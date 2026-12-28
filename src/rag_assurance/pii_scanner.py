"""Deterministic pre-ingestion PII/PHI regex scanner and redactor."""

from __future__ import annotations

import re

PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "medicaid_id",
        re.compile(
            r"\b[A-Z]{2}\d{5}[A-Z]\b"
            r"|(?i:\bmedicaid\s*(?:id|number|#)\s*[:#]?\s*[A-Z0-9-]{6,12}\b)"
        ),
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "phone",
        re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"),
    ),
    (
        "street_address",
        re.compile(
            r"\b\d{1,5}\s+[A-Z][A-Za-z0-9.\-']+(?:\s+[A-Z][A-Za-z0-9.\-']+){0,3}\s+"
            r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Place|Pl)\.?\b"
        ),
    ),
)


def detect_pii_types(text: str) -> tuple[str, ...]:
    """Return sorted unique PII/PHI categories matched in ``text`` without raw values."""
    matched = [label for label, pattern in PII_PATTERNS if pattern.search(text)]
    return tuple(sorted(matched))


def redact_pii(text: str) -> str:
    """Replace matched PII/PHI spans in ``text`` with bracketed redaction tokens."""
    redacted = text
    for label, pattern in PII_PATTERNS:
        redacted = pattern.sub(f"[REDACTED_{label.upper()}]", redacted)
    return redacted
