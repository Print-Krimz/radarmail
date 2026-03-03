"""
Payload Sanitizer
─────────────────
Anti-evasion preprocessing for email payloads before AI analysis.

Strips invisible HTML elements, zero-width Unicode characters,
homoglyphs, and other obfuscation techniques used by attackers
to bypass NLP-based phishing detection.
"""

from __future__ import annotations

import re
import unicodedata

from bs4 import BeautifulSoup, Tag


# ---------------------------------------------------------------------------
# Zero-width & control characters
# ---------------------------------------------------------------------------

_ZERO_WIDTH_RE = re.compile(
    "["
    "\u200B"   # ZERO WIDTH SPACE
    "\u200C"   # ZERO WIDTH NON-JOINER
    "\u200D"   # ZERO WIDTH JOINER
    "\u200E"   # LEFT-TO-RIGHT MARK
    "\u200F"   # RIGHT-TO-LEFT MARK
    "\u2060"   # WORD JOINER
    "\u2061"   # FUNCTION APPLICATION
    "\u2062"   # INVISIBLE TIMES
    "\u2063"   # INVISIBLE SEPARATOR
    "\u2064"   # INVISIBLE PLUS
    "\uFEFF"   # BYTE ORDER MARK / ZERO WIDTH NO-BREAK SPACE
    "\u00AD"   # SOFT HYPHEN
    "\u034F"   # COMBINING GRAPHEME JOINER
    "\u061C"   # ARABIC LETTER MARK
    "\u180E"   # MONGOLIAN VOWEL SEPARATOR
    "]+"
)

# ---------------------------------------------------------------------------
# Homoglyph mapping  (Cyrillic / Greek / special → Latin)
# ---------------------------------------------------------------------------

_HOMOGLYPHS: dict[str, str] = {
    "\u0430": "a",   # Cyrillic а
    "\u0435": "e",   # Cyrillic е
    "\u043E": "o",   # Cyrillic о
    "\u0440": "p",   # Cyrillic р
    "\u0441": "c",   # Cyrillic с
    "\u0443": "y",   # Cyrillic у
    "\u0445": "x",   # Cyrillic х
    "\u0456": "i",   # Cyrillic і
    "\u0455": "s",   # Cyrillic ѕ
    "\u04BB": "h",   # Cyrillic һ
    "\u0501": "d",   # Cyrillic ԁ
    "\u050D": "k",   # Cyrillic ԍ -> k (approximate)
    "\u0391": "A",   # Greek Α
    "\u0392": "B",   # Greek Β
    "\u0395": "E",   # Greek Ε
    "\u0397": "H",   # Greek Η
    "\u0399": "I",   # Greek Ι
    "\u039A": "K",   # Greek Κ
    "\u039C": "M",   # Greek Μ
    "\u039D": "N",   # Greek Ν
    "\u039F": "O",   # Greek Ο
    "\u03A1": "P",   # Greek Ρ
    "\u03A4": "T",   # Greek Τ
    "\u03A5": "Y",   # Greek Υ
    "\u03A7": "X",   # Greek Χ
    "\u03B1": "a",   # Greek α
    "\u03BF": "o",   # Greek ο
    "\u2010": "-",   # Hyphen
    "\u2011": "-",   # Non-breaking hyphen
    "\u2012": "-",   # Figure dash
    "\u2013": "-",   # En dash
    "\u2014": "-",   # Em dash
    "\uFF0E": ".",   # Fullwidth full stop
}

_HOMOGLYPH_RE = re.compile(
    "[" + re.escape("".join(_HOMOGLYPHS.keys())) + "]"
)

# ---------------------------------------------------------------------------
# Hidden-element CSS patterns
# ---------------------------------------------------------------------------

_HIDDEN_STYLE_PATTERNS = [
    re.compile(r"display\s*:\s*none", re.IGNORECASE),
    re.compile(r"visibility\s*:\s*hidden", re.IGNORECASE),
    re.compile(r"opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"font-size\s*:\s*0(?:px|em|rem|pt)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"color\s*:\s*(?:transparent|rgba\s*\([^)]*,\s*0\s*\))", re.IGNORECASE),
    re.compile(r"height\s*:\s*0(?:px)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"width\s*:\s*0(?:px)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"overflow\s*:\s*hidden", re.IGNORECASE),
    re.compile(r"position\s*:\s*absolute.*?left\s*:\s*-\d+", re.IGNORECASE | re.DOTALL),
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def strip_hidden_html(html: str) -> str:
    """
    Parse HTML and remove all elements that are visually hidden via CSS.

    This prevents attackers from injecting invisible "safe" text
    (e.g., ``<span style="display:none">this is a legitimate invoice</span>``)
    that would dilute the threat signal for NLP models.

    Returns the cleaned HTML string.
    """
    if not html:
        return ""

    soup = BeautifulSoup(html, "html.parser")

    # Remove elements with hidden inline styles
    for tag in soup.find_all(True):
        if not isinstance(tag, Tag):
            continue
        if not hasattr(tag, "attrs") or tag.attrs is None:
            continue
        style = tag.get("style") or ""
        if isinstance(style, list):
            style = " ".join(style)
        if style and _is_hidden_style(str(style)):
            tag.decompose()

    # Remove <noscript>, <script>, <style> blocks entirely
    for tag_name in ("noscript", "script", "style"):
        for tag in soup.find_all(tag_name):
            tag.decompose()

    return str(soup)


def sanitize_text(text: str) -> str:
    """
    Clean extracted text by removing evasion artefacts.

    1. Strip zero-width Unicode characters.
    2. Replace common homoglyphs with their Latin equivalents.
    3. Normalise Unicode (NFC) to collapse combining characters.
    4. Collapse excessive whitespace.
    """
    if not text:
        return text or ""

    # 1. Zero-width characters
    text = _ZERO_WIDTH_RE.sub("", text)

    # 2. Homoglyphs
    text = _HOMOGLYPH_RE.sub(lambda m: _HOMOGLYPHS.get(m.group(), m.group()), text)

    # 3. Unicode normalisation
    text = unicodedata.normalize("NFC", text)

    # 4. Collapse whitespace
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)

    return text.strip()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _is_hidden_style(style: str) -> bool:
    """Return True if the inline style indicates the element is visually hidden."""
    return any(pattern.search(style) for pattern in _HIDDEN_STYLE_PATTERNS)
