"""Checksum-validated Iranian PII detector and redactor.

Unlike naive regex filters that cause high false positives on random tracking
numbers, every high-impact identifier is mathematically validated:
- Iranian National ID (کد ملی): 10 digits with Mod-11 checksum
- Iranian Sheba / IBAN (شبا): IR + 24 digits with ISO 7064 Mod-97
- Bank Card (شماره کارت): 16 digits with Luhn checksum
- Iranian Mobile: 09xxxxxxxxx / +989xxxxxxxxx across Persian/Arabic/ASCII digits
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from app.persian_normalizer import normalize_digits

# Digit patterns allow Persian, Arabic-Indic, and ASCII digits so matches preserve original spans
_D = r"[0-9\u06f0-\u06f9\u0660-\u0669]"
_D0 = r"[0\u06f0\u0660]"
_D8 = r"[8\u06f8\u0668]"
_D9 = r"[9\u06f9\u0669]"
_SHEBA_RE = re.compile(rf"(?<![A-Za-z0-9])IR(?:[\s\-]?{_D}){{24}}(?!{_D})", re.IGNORECASE)
_CARD_RE = re.compile(rf"(?<!{_D})(?:{_D}{{4}}[\s\-]?){{3}}{_D}{{4}}(?!{_D})")
_MOBILE_RE = re.compile(rf"(?<!{_D})(?:\+{_D9}{_D8}|{_D0}{_D0}{_D9}{_D8}|{_D0}){_D9}{_D}{{9}}(?!{_D})")
_NATIONAL_ID_RE = re.compile(rf"(?<!{_D}){_D}{{10}}(?!{_D})")

_IR_BANK_BINS = {
    "603799": "بانک ملی",
    "589210": "بانک سپه",
    "627648": "بانک توسعه صادرات",
    "627961": "بانک صنعت و معدن",
    "603770": "بانک کشاورزی",
    "628023": "بانک مسکن",
    "627760": "پست بانک",
    "627412": "بانک اقتصاد نوین",
    "622106": "بانک پارسیان",
    "639347": "بانک پاسارگاد",
    "627488": "بانک کارآفرین",
    "621986": "بانک سامان",
    "639346": "بانک سینا",
    "639607": "بانک سرمایه",
    "502229": "بانک پاسارگاد",
    "610433": "بانک ملت",
    "585983": "بانک تجارت",
    "627353": "بانک تجارت",
    "589463": "بانک رفاه",
    "603769": "بانک صادرات",
    "636214": "بانک آینده",
    "505416": "بانک گردشگری",
}

_PLACEHOLDERS = {
    "NATIONAL_ID": "[NATIONAL_ID_REDACTED]",
    "SHEBA": "[SHEBA_REDACTED]",
    "CARD": "[CARD_REDACTED]",
    "MOBILE": "[MOBILE_REDACTED]",
}


@dataclass(frozen=True)
class PiiFinding:
    entity_type: str
    masked_preview: str
    start: int
    end: int
    note: str = ""


@dataclass
class PiiScanResult:
    redacted_text: str
    findings: list[PiiFinding] = field(default_factory=list)
    blocked: bool = False


def validate_national_id(code: str) -> bool:
    """Validate a 10-digit Iranian National ID using the official Mod-11 checksum."""
    digits = normalize_digits(code).strip()
    if len(digits) != 10 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False

    checksum = sum(int(digits[i]) * (10 - i) for i in range(9))
    remainder = checksum % 11
    control = int(digits[9])
    expected = remainder if remainder < 2 else 11 - remainder
    return control == expected


def validate_sheba(iban: str) -> bool:
    """Validate an Iranian Sheba (IBAN) using ISO 7064 Mod-97."""
    cleaned = re.sub(r"[\s\-]", "", normalize_digits(iban)).upper()
    if len(cleaned) != 26 or not cleaned.startswith("IR") or not cleaned[2:].isdigit():
        return False

    # Move country code & check digits to end: IR -> 1827
    rearranged = cleaned[4:] + "1827" + cleaned[2:4]
    remainder = 0
    for ch in rearranged:
        remainder = (remainder * 10 + int(ch)) % 97
    return remainder == 1


def validate_luhn(card: str) -> bool:
    """Validate a 16-digit bank card number using the Luhn algorithm."""
    digits = re.sub(r"[\s\-]", "", normalize_digits(card))
    if len(digits) != 16 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _preview(value: str) -> str:
    cleaned = re.sub(r"[\s\-]", "", normalize_digits(value))
    if len(cleaned) <= 6:
        return "***"
    return f"{cleaned[:3]}***{cleaned[-2:]}"


def _overlaps(span: tuple[int, int], existing: list[tuple[int, int]]) -> bool:
    s, e = span
    return any(not (e <= es or s >= ee) for es, ee in existing)


def scan_and_redact_pii(
    text: str,
    mode: Literal["mask", "block"] = "mask",
) -> PiiScanResult:
    """Detect checksum-validated Iranian PII entities and mask or block them."""
    if not text:
        return PiiScanResult(redacted_text="")

    candidates: list[PiiFinding] = []
    claimed_spans: list[tuple[int, int]] = []

    # 1. Sheba (longest first to avoid partial National ID / mobile overlap)
    for match in _SHEBA_RE.finditer(text):
        raw = match.group(0)
        if validate_sheba(raw) and not _overlaps(match.span(), claimed_spans):
            claimed_spans.append(match.span())
            candidates.append(
                PiiFinding("SHEBA", _preview(raw), match.start(), match.end(), "ISO 7064 Mod-97")
            )

    # 2. Bank card (16-digit Luhn)
    for match in _CARD_RE.finditer(text):
        raw = match.group(0)
        if validate_luhn(raw) and not _overlaps(match.span(), claimed_spans):
            digits = re.sub(r"[\s\-]", "", normalize_digits(raw))
            bank = _IR_BANK_BINS.get(digits[:6], "کارت شتابی")
            claimed_spans.append(match.span())
            candidates.append(
                PiiFinding("CARD", _preview(raw), match.start(), match.end(), f"Luhn ({bank})")
            )

    # 3. Iranian mobile numbers
    for match in _MOBILE_RE.finditer(text):
        raw = match.group(0)
        if not _overlaps(match.span(), claimed_spans):
            claimed_spans.append(match.span())
            candidates.append(
                PiiFinding("MOBILE", _preview(raw), match.start(), match.end(), "IR Mobile")
            )

    # 4. Iranian National ID (10-digit Mod-11)
    for match in _NATIONAL_ID_RE.finditer(text):
        raw = match.group(0)
        if validate_national_id(raw) and not _overlaps(match.span(), claimed_spans):
            claimed_spans.append(match.span())
            candidates.append(
                PiiFinding("NATIONAL_ID", _preview(raw), match.start(), match.end(), "Mod-11")
            )

    if not candidates:
        return PiiScanResult(redacted_text=text, findings=[], blocked=False)

    # Replace right-to-left so character offsets remain exact
    redacted = text
    for finding in sorted(candidates, key=lambda f: f.start, reverse=True):
        placeholder = _PLACEHOLDERS[finding.entity_type]
        redacted = redacted[: finding.start] + placeholder + redacted[finding.end :]

    candidates.sort(key=lambda f: f.start)
    return PiiScanResult(
        redacted_text=redacted,
        findings=candidates,
        blocked=(mode == "block"),
    )
