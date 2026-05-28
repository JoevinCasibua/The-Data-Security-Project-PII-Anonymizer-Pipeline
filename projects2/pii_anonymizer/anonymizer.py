"""
PII detection and masking engine.

Detects emails, phone numbers, credit cards, SSNs, and IP addresses using
regex, then applies a configurable masking strategy (partial mask, full
mask, or SHA-256 hash). Credit card matches are validated with the Luhn
checksum to keep false positives low.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Iterable


class PIIType(str, Enum):
    EMAIL = "email"
    PHONE = "phone"
    CREDIT_CARD = "credit_card"
    SSN = "ssn"
    IPV4 = "ipv4"


class MaskStrategy(str, Enum):
    PARTIAL = "partial"  # j***@gmail.com, ****-****-****-1234
    FULL = "full"        # [REDACTED:EMAIL]
    HASH = "hash"        # SHA-256 hex digest (deterministic, salted)


# --- Regex patterns -------------------------------------------------------
#
# Patterns are written to err on the side of catching PII even when the
# surrounding text is noisy (e.g., punctuation, spaces, dashes inside
# numbers). The credit card pattern is intentionally permissive and is
# followed by a Luhn check in `_is_valid_card` to filter false positives.

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9](?:[A-Za-z0-9._%+\-]*[A-Za-z0-9])?"
    r"@[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?\.[A-Za-z]{2,}\b"
)

# Credit card: either a contiguous 13–19 digit run, or 4-digit groups
# separated by a space or dash (the standard human-readable format), or
# the 4-6-5 Amex grouping. Anything else fails the Luhn check downstream.
_CARD_RE = re.compile(
    r"(?<!\d)"
    r"(?:"
    r"\d{13,19}"
    r"|\d{4}[ \-]{1,2}\d{4}[ \-]{1,2}\d{4}[ \-]{1,2}\d{1,7}"
    r"|\d{4}[ \-]{1,2}\d{6}[ \-]{1,2}\d{4,5}"
    r")"
    r"(?!\d)"
)

# Phone numbers: we require at least one strong "phone-shaped" cue
# (leading `+`, parens around an area code, dashes/dots between groups,
# or a PH-mobile leading `0`). Pure space-separated digit runs are too
# ambiguous to claim as phone numbers without false positives.
_PHONE_PATTERNS = [
    # International: +CC followed by 8–13 digits with optional separators.
    re.compile(r"(?<!\w)\+\d{1,3}[\s.\-]?(?:\d[\s.\-]?){7,12}\d(?!\w)"),
    # Parenthesized area code: (NN) NNNN NNNN, (NNN) NNN-NNNN, etc.
    re.compile(r"(?<!\w)\(\d{1,4}\)[\s.\-]{0,2}\d{3,4}[\s.\-]{0,2}\d{3,4}(?!\w)"),
    # NNN-NNN-NNNN / NNN.NNN.NNNN — dash or dot is mandatory.
    re.compile(r"(?<!\w)\d{3}[.\-]\d{3,4}[.\-]\d{3,4}(?!\w)"),
    # Philippines mobile bare form: 0 followed by exactly 10 digits.
    re.compile(r"(?<!\w)0\d{10}(?!\w)"),
]

_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")

_IPV4_RE = re.compile(
    r"(?<!\d)"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?!\d)"
)


def _is_valid_card(digits: str) -> bool:
    """Luhn checksum. Filters out arbitrary 13–19 digit runs."""
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = ord(ch) - 48
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# --- Masking strategies ---------------------------------------------------

def _mask_email_partial(value: str) -> str:
    local, _, domain = value.partition("@")
    if not domain:
        return "***"
    if len(local) <= 1:
        masked_local = local + "***"
    else:
        masked_local = local[0] + "*" * max(3, len(local) - 1)
    return f"{masked_local}@{domain}"


def _mask_card_partial(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if len(digits) < 4:
        return "*" * len(digits)
    last4 = digits[-4:]
    return f"{'*' * (len(digits) - 4)}{last4}"


def _mask_phone_partial(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if len(digits) <= 4:
        return "*" * len(digits)
    return "*" * (len(digits) - 4) + digits[-4:]


def _mask_ssn_partial(value: str) -> str:
    return "***-**-" + value[-4:]


def _mask_ipv4_partial(value: str) -> str:
    parts = value.split(".")
    return f"{parts[0]}.{parts[1]}.*.*"


_PARTIAL_MASKERS: dict[PIIType, Callable[[str], str]] = {
    PIIType.EMAIL: _mask_email_partial,
    PIIType.CREDIT_CARD: _mask_card_partial,
    PIIType.PHONE: _mask_phone_partial,
    PIIType.SSN: _mask_ssn_partial,
    PIIType.IPV4: _mask_ipv4_partial,
}


@dataclass(frozen=True)
class _Match:
    start: int
    end: int
    value: str
    pii_type: PIIType


class Anonymizer:
    """
    Detects and masks PII in arbitrary strings.

        >>> a = Anonymizer()
        >>> a.anonymize("Email me at juan@gmail.com")
        'Email me at j***@gmail.com'

    Pass `strategy=MaskStrategy.HASH` with a `hash_salt` to get a
    deterministic but irreversible mapping — useful when a downstream
    test still needs referential integrity (same customer → same token)
    without exposing the raw value.
    """

    def __init__(
        self,
        strategy: MaskStrategy = MaskStrategy.PARTIAL,
        hash_salt: str = "",
        types: Iterable[PIIType] | None = None,
    ) -> None:
        self.strategy = strategy
        self.hash_salt = hash_salt
        self.types = set(types) if types is not None else set(PIIType)

    def _mask(self, value: str, pii_type: PIIType) -> str:
        if self.strategy is MaskStrategy.FULL:
            return f"[REDACTED:{pii_type.value.upper()}]"
        if self.strategy is MaskStrategy.HASH:
            payload = (self.hash_salt + value).encode("utf-8")
            return f"<{pii_type.value}:{hashlib.sha256(payload).hexdigest()[:16]}>"
        return _PARTIAL_MASKERS[pii_type](value)

    def _scan(self, text: str) -> list[_Match]:
        matches: list[_Match] = []

        if PIIType.EMAIL in self.types:
            for m in _EMAIL_RE.finditer(text):
                matches.append(_Match(m.start(), m.end(), m.group(), PIIType.EMAIL))

        if PIIType.CREDIT_CARD in self.types:
            for m in _CARD_RE.finditer(text):
                digits = re.sub(r"\D", "", m.group())
                if _is_valid_card(digits):
                    matches.append(_Match(m.start(), m.end(), m.group(), PIIType.CREDIT_CARD))

        if PIIType.SSN in self.types:
            for m in _SSN_RE.finditer(text):
                matches.append(_Match(m.start(), m.end(), m.group(), PIIType.SSN))

        if PIIType.PHONE in self.types:
            for pattern in _PHONE_PATTERNS:
                for m in pattern.finditer(text):
                    matches.append(_Match(m.start(), m.end(), m.group(), PIIType.PHONE))

        if PIIType.IPV4 in self.types:
            for m in _IPV4_RE.finditer(text):
                matches.append(_Match(m.start(), m.end(), m.group(), PIIType.IPV4))

        # Higher-priority types win when spans overlap (e.g., a digit run
        # matched as both card and phone — the card match should stand).
        priority = {
            PIIType.EMAIL: 0,
            PIIType.CREDIT_CARD: 1,
            PIIType.SSN: 2,
            PIIType.IPV4: 3,
            PIIType.PHONE: 4,
        }
        matches.sort(key=lambda m: (m.start, priority[m.pii_type]))
        deduped: list[_Match] = []
        for m in matches:
            if deduped and m.start < deduped[-1].end:
                continue
            deduped.append(m)
        return deduped

    def find(self, text: str) -> list[tuple[PIIType, str]]:
        """Return every PII match in `text` as (type, raw_value) pairs."""
        return [(m.pii_type, m.value) for m in self._scan(text)]

    def anonymize(self, text: str) -> str:
        """Return `text` with every PII match replaced by its masked form."""
        if text is None:
            return text
        out: list[str] = []
        cursor = 0
        for m in self._scan(text):
            out.append(text[cursor:m.start])
            out.append(self._mask(m.value, m.pii_type))
            cursor = m.end
        out.append(text[cursor:])
        return "".join(out)
