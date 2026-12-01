"""Deterministic PII detectors and redactors."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Iterable, Literal

Strategy = Literal["mask", "hash", "tokenize"]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# 12 digits, optional 4-4-4 grouping; first digit 2-9 as in UIDAI format notes.
AADHAAR_RE = re.compile(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b")
PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
# 13-19 digits, optional spaces or dashes; confirmed with Luhn below.
CC_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
# Indian mobiles (optional +91) and a conservative US/NANP pattern.
IN_PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)")
US_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)"
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
API_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{20,})\b")

# Higher number wins when spans overlap.
PRIORITY = {
    "api_key": 90,
    "jwt": 80,
    "credit_card": 70,
    "aadhaar": 60,
    "pan": 50,
    "ssn": 40,
    "email": 30,
    "phone": 20,
}


@dataclass(frozen=True)
class PiiFinding:
    pii_type: str
    start: int
    end: int
    value: str
    replacement: str


@dataclass
class RedactionResult:
    text: str
    findings: list[PiiFinding] = field(default_factory=list)
    token_map: dict[str, str] = field(default_factory=dict)


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, digit in enumerate(digits):
        if i % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _mask_value(pii_type: str, value: str) -> str:
    if pii_type == "email":
        local, _, domain = value.partition("@")
        head = local[:1] if local else "*"
        return f"{head}***@{domain}"
    digits = [c for c in value if c.isdigit()]
    if pii_type in {"credit_card", "aadhaar", "ssn"} and len(digits) >= 4:
        return f"****{''.join(digits[-4:])}"
    if pii_type == "phone" and len(digits) >= 4:
        return f"*******{''.join(digits[-4:])}"
    if len(value) <= 4:
        return "*" * len(value)
    return value[0] + ("*" * (len(value) - 2)) + value[-1]


def _hash_value(pii_type: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
    return f"[{pii_type.upper()}:{digest}]"


def _iter_raw_matches(text: str) -> Iterable[tuple[str, int, int, str]]:
    for match in EMAIL_RE.finditer(text):
        yield "email", match.start(), match.end(), match.group()
    for match in AADHAAR_RE.finditer(text):
        yield "aadhaar", match.start(), match.end(), match.group()
    for match in PAN_RE.finditer(text):
        yield "pan", match.start(), match.end(), match.group()
    for match in CC_RE.finditer(text):
        raw = match.group()
        if luhn_ok(raw):
            yield "credit_card", match.start(), match.end(), raw
    for match in SSN_RE.finditer(text):
        yield "ssn", match.start(), match.end(), match.group()
    for pattern in (IN_PHONE_RE, US_PHONE_RE):
        for match in pattern.finditer(text):
            yield "phone", match.start(), match.end(), match.group()
    for match in JWT_RE.finditer(text):
        yield "jwt", match.start(), match.end(), match.group()
    for match in API_KEY_RE.finditer(text):
        yield "api_key", match.start(), match.end(), match.group()


def _resolve_overlaps(candidates: list[tuple[str, int, int, str]]) -> list[tuple[str, int, int, str]]:
    ordered = sorted(candidates, key=lambda item: (item[1], -PRIORITY[item[0]], -(item[2] - item[1])))
    kept: list[tuple[str, int, int, str]] = []
    for item in ordered:
        _, start, end, _ = item
        if any(start < k_end and end > k_start for _, k_start, k_end, _ in kept):
            continue
        kept.append(item)
    return sorted(kept, key=lambda item: item[1])


def detect(text: str) -> list[tuple[str, int, int, str]]:
    return _resolve_overlaps(list(_iter_raw_matches(text)))


def redact(text: str, strategy: Strategy = "tokenize") -> RedactionResult:
    matches = detect(text)
    findings: list[PiiFinding] = []
    token_map: dict[str, str] = {}
    counters: dict[str, int] = {}
    pieces: list[str] = []
    cursor = 0

    for pii_type, start, end, value in matches:
        counters[pii_type] = counters.get(pii_type, 0) + 1
        if strategy == "tokenize":
            replacement = f"[{pii_type.upper()}_{counters[pii_type]}]"
            token_map[replacement] = value
        elif strategy == "hash":
            replacement = _hash_value(pii_type, value)
        else:
            replacement = _mask_value(pii_type, value)

        pieces.append(text[cursor:start])
        pieces.append(replacement)
        findings.append(
            PiiFinding(
                pii_type=pii_type,
                start=start,
                end=end,
                value=value,
                replacement=replacement,
            )
        )
        cursor = end

    pieces.append(text[cursor:])
    return RedactionResult(text="".join(pieces), findings=findings, token_map=token_map)
