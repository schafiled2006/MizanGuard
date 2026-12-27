import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.pii_detector import (
    scan_and_redact_pii,
    validate_luhn,
    validate_national_id,
    validate_sheba,
)


def test_national_id_checksum_accepts_valid_and_rejects_invalid():
    assert validate_national_id("0084575948") is True
    assert validate_national_id("۰۰۸۴۵۷۵۹۴۸") is True  # Persian digits
    assert validate_national_id("1111111111") is False  # Repeated digits
    assert validate_national_id("1234567890") is False  # Invalid Mod-11


def test_sheba_iso7064_mod97_validation():
    assert validate_sheba("IR062960000000100324200001") is True
    assert validate_sheba("IR06 2960 0000 0010 0324 2000 01") is True
    assert validate_sheba("IR062960000000100324200002") is False  # Tampered check


def test_card_luhn_validation():
    assert validate_luhn("6104337542198302") is True
    assert validate_luhn("6104-3375-4219-8302") is True
    assert validate_luhn("6104337542198303") is False


def test_scan_and_redact_masks_valid_pii_but_keeps_fake_tracking_number():
    text = (
        "کدملی من ۰۰۸۴۵۷۵۹۴۸ و شماره پیگیری ۱۲۳۴۵۶۷۸۹۰ و کارت 6104-3375-4219-8302 "
        "و شبا IR062960000000100324200001 و موبایل ۰۹۱۲۳۴۵۶۷۸۹ است."
    )
    res = scan_and_redact_pii(text, mode="mask")

    assert res.blocked is False
    assert "[NATIONAL_ID_REDACTED]" in res.redacted_text
    assert "[CARD_REDACTED]" in res.redacted_text
    assert "[SHEBA_REDACTED]" in res.redacted_text
    assert "[MOBILE_REDACTED]" in res.redacted_text
    # False-positive prevention: invalid 10-digit tracking number remains untouched
    assert "۱۲۳۴۵۶۷۸۹۰" in res.redacted_text
    assert {f.entity_type for f in res.findings} == {"NATIONAL_ID", "CARD", "SHEBA", "MOBILE"}


def test_scan_and_redact_block_mode():
    res = scan_and_redact_pii("شماره کارت: 6104337542198302", mode="block")
    assert res.blocked is True
    assert len(res.findings) == 1
