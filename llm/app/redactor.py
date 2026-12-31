"""Secret, API key, token, and Indian/global PII redaction before LLM triage.

Aligned with India DPDP Act 2023 data minimization, GDPR Art. 5(1)(c),
and PCI-DSS log hygiene.
"""

import os
import re
from typing import Any

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-\._~\+\/]+=*"), r"\1[REDACTED_TOKEN]"),
    (
        re.compile(
            r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|token|aadhaar|pan|passport|voter[_-]?id|ssn)\s*[:=]\s*)[^\s&,;\"']+"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"\b(sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{25,}|ghp_[0-9A-Za-z]{25,})\b"),
        "[REDACTED_KEY]",
    ),
    # JWT tokens
    (
        re.compile(r"\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Emails
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    # Indian UPI IDs
    (
        re.compile(
            r"(?i)\b[A-Za-z0-9._-]{2,}@(okhdfcbank|okicici|okaxis|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|kotak|sbi|hdfcbank)\b"
        ),
        "[REDACTED_UPI]",
    ),
    # Indian GSTIN (15-char tax ID)
    (
        re.compile(r"\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}\b"),
        "[REDACTED_GSTIN]",
    ),
    # Indian PAN (Permanent Account Number)
    (
        re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        "[REDACTED_PAN]",
    ),
    # Indian IFSC bank code
    (
        re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
        "[REDACTED_IFSC]",
    ),
    # Grouped payment cards (PCI-DSS) — must run BEFORE Aadhaar (3x4 digits)
    (
        re.compile(r"\b(?:\d{4}[\s-]){3}\d{4}\b"),
        "[REDACTED_CARD]",
    ),
    # Aadhaar number (12 digits starting 2-9, spaced/dashed)
    (
        re.compile(r"\b[2-9][0-9]{3}[\s-][0-9]{4}[\s-][0-9]{4}\b"),
        "[REDACTED_AADHAAR]",
    ),
    # Indian mobile numbers (+91 or 0 prefix)
    (
        re.compile(r"(?:\+91[\s-]?|\b0)[6-9][0-9]{9}\b"),
        "[REDACTED_PHONE]",
    ),
    # US SSN format (global baseline)
    (
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
]

_IPV4_PATTERN = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b")
_IPV6_PATTERN = re.compile(r"\b([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")


def redact_text(text: str, mask_ips: bool | None = None) -> tuple[str, int]:
    if mask_ips is None:
        mask_ips = os.getenv("LLM_MASK_IPS", "false").lower() == "true"
    count = 0
    out = text
    for pattern, repl in _PATTERNS:
        out, n = pattern.subn(repl, out)
        count += n
    if mask_ips:
        out, n4 = _IPV4_PATTERN.subn(r"\1.xxx", out)
        out, n6 = _IPV6_PATTERN.subn("[MASKED_IPV6]", out)
        count += n4 + n6
    return out, count


def redact_obj(obj: Any, mask_ips: bool | None = None) -> tuple[Any, int]:
    if isinstance(obj, str):
        return redact_text(obj, mask_ips=mask_ips)
    if isinstance(obj, dict):
        total = 0
        cleaned = {}
        for k, v in obj.items():
            cv, n = redact_obj(v, mask_ips=mask_ips)
            cleaned[k] = cv
            total += n
        return cleaned, total
    if isinstance(obj, list):
        total = 0
        items = []
        for v in obj:
            cv, n = redact_obj(v, mask_ips=mask_ips)
            items.append(cv)
            total += n
        return items, total
    return obj, 0
