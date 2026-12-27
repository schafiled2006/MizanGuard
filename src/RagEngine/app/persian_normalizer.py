"""Persian text normalization and anti-bypass deobfuscation utilities.

Handles:
- Arabic to Persian character mapping (ك->ک, ي/ى->ی, ة->ه, etc.)
- Persian (۰-۹) and Arabic-Indic (٠-٩) digit normalization to ASCII
- Zero-width and BiDi control character stripping for security inspection
- Guarded Base64 UTF-8 payload decoding to defeat encoded prompt injections
"""

from __future__ import annotations

import base64
import re
import unicodedata

_CHAR_TRANSLATION = str.maketrans(
    {
        "\u0643": "\u06a9",  # Arabic Kaf -> Persian Kaf
        "\u064a": "\u06cc",  # Arabic Yeh -> Persian Yeh
        "\u0649": "\u06cc",  # Alef Maksura -> Persian Yeh
        "\u0626": "\u06cc",  # Yeh with Hamza -> Persian Yeh (optional canonicalization)
        "\u0629": "\u0647",  # Teh Marbuta -> Heh
        "\u06c0": "\u0647",  # Heh with Yeh above -> Heh
        "\u0623": "\u0627",  # Alef with Hamza above -> Alef
        "\u0625": "\u0627",  # Alef with Hamza below -> Alef
        "\u0622": "\u0627",  # Alef with Madda -> Alef
        "\u0640": "",  # Tatweel / Kashida
    }
)

_DIGIT_TRANSLATION = str.maketrans(
    "\u06f0\u06f1\u06f2\u06f3\u06f4\u06f5\u06f6\u06f7\u06f8\u06f9"
    "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669",
    "01234567890123456789",
)

# Invisible zero-width and BiDi override characters commonly used in bypass attacks
_STEALTH_CHARS_RE = re.compile(
    r"[\u200b\u200d\u200e\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad]"
)

# Arabic diacritics (tashkeel)
_DIACRITICS_RE = re.compile(r"[\u064b-\u065f\u0670]")

_WHITESPACE_RE = re.compile(r"[ \t\r\f\v]+")
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])")


def normalize_digits(text: str) -> str:
    """Convert Persian and Arabic-Indic digits into ASCII digits."""
    if not text:
        return ""
    return text.translate(_DIGIT_TRANSLATION)


def normalize_persian(text: str, *, strip_zwnj: bool = False) -> str:
    """Normalize Persian text for reliable search indexing and security inspection.

    When ``strip_zwnj=True``, zero-width non-joiners (\\u200c) are removed so
    obfuscated words like ``د\\u200cستو\\u200cرات`` collapse into ``دستورات``.
    """
    if not text:
        return ""

    result = unicodedata.normalize("NFKC", text)
    result = normalize_digits(result)
    result = _STEALTH_CHARS_RE.sub("", result)
    result = _DIACRITICS_RE.sub("", result)
    result = result.translate(_CHAR_TRANSLATION)

    if strip_zwnj:
        result = result.replace("\u200c", "")
    else:
        # Collapse duplicate ZWNJs
        result = re.sub(r"\u200c{2,}", "\u200c", result)

    # Collapse spaces line by line while preserving newlines
    lines = [_WHITESPACE_RE.sub(" ", line).strip() for line in result.splitlines()]
    return "\n".join(lines).strip()


def _try_decode_base64_utf8(token: str) -> str | None:
    """Decode a Base64 token if and only if it yields readable UTF-8 text."""
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None

    if len(raw) < 8:
        return None

    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
    if not decoded or (printable_count / len(decoded)) < 0.85:
        return None

    return decoded


def deobfuscate_for_security(text: str) -> list[str]:
    """Return normalized text variants for security scanning.

    Always includes the canonicalized text (with ZWNJ and stealth chars stripped),
    plus any decoded readable UTF-8 Base64 segments found inside the input.
    """
    variants = [normalize_persian(text, strip_zwnj=True)]
    seen = {variants[0]}

    for match in _BASE64_CANDIDATE_RE.finditer(text):
        decoded = _try_decode_base64_utf8(match.group(0))
        if decoded:
            normalized_decoded = normalize_persian(decoded, strip_zwnj=True)
            if normalized_decoded and normalized_decoded not in seen:
                seen.add(normalized_decoded)
                variants.append(normalized_decoded)

    return variants
