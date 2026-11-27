"""
Lookalike character tables used to build a "skeleton" of a domain.

Two strings that look the same to a human should produce the same skeleton.
The built-in tables cover the most abused Latin/Cyrillic/Greek lookalikes
plus Arabic/Persian variants (the unique part of this project).

You can extend coverage with the official Unicode confusables list:
    python tools/fetch_confusables.py
which saves data/confusables.txt; it is loaded automatically if present.
"""

from pathlib import Path

# --- Cyrillic / Greek letters that look like Latin letters -----------------
LATIN_LOOKALIKES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i",
    "ј": "j", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c",
    "т": "t", "у": "y", "х": "x", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    "ɡ": "g", "ӏ": "l", "ь": "b",
    # Greek
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "γ": "y",
    # Latin extended / IPA
    "ı": "i", "ɩ": "i", "ł": "l", "ʟ": "l", "ɑ": "a", "ǝ": "e", "ɛ": "e",
    "ɵ": "o", "ø": "o", "ß": "b",
}

# --- ASCII tricks: digits/symbols that pass as letters ---------------------
# Applied to BOTH the protected domain and the candidate, so the canonical
# letter chosen here does not matter, only that lookalikes collapse together.
ASCII_LOOKALIKES = {
    "0": "o", "1": "l", "i": "l", "|": "l", "3": "e", "5": "s", "@": "a",
    "$": "s",
}

# Multi-character lookalikes ("rn" looks like "m").
MULTI_CHAR_LOOKALIKES = [
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
]

# --- Arabic / Persian / Urdu variants (the unique part) ---------------------
ARABIC_LOOKALIKES = {
    # Kaf variants
    "ک": "ك",  # ک Persian KEHEH      -> ك
    "ڪ": "ك",  # ڪ SWASH KAF          -> ك
    # Yeh variants
    "ی": "ي",  # ی Farsi YEH           -> ي
    "ى": "ي",  # ى ALEF MAKSURA        -> ي
    "ې": "ي",  # ې
    "ۍ": "ي",  # ۍ
    "ئ": "ي",  # ئ YEH with HAMZA      -> ي
    # Heh / Teh marbuta variants
    "ة": "ه",  # ة TEH MARBUTA         -> ه
    "ھ": "ه",  # ھ HEH DOACHASHMEE     -> ه
    "ہ": "ه",  # ہ HEH GOAL            -> ه
    "ە": "ه",  # ە AE                  -> ه
    # Alef variants
    "أ": "ا",  # أ
    "إ": "ا",  # إ
    "آ": "ا",  # آ
    "ٱ": "ا",  # ٱ ALEF WASLA
    # Waw with hamza
    "ؤ": "و",  # ؤ                     -> و
}

# Persian (Extended Arabic-Indic) digits look like Arabic-Indic digits.
# Both are folded to ASCII digits for comparison.
ARABIC_DIGITS = {chr(0x0660 + i): str(i) for i in range(10)}      # ٠-٩
PERSIAN_DIGITS = {chr(0x06F0 + i): str(i) for i in range(10)}     # ۰-۹

# Letters that are normal in Persian/Urdu but are a red flag in a domain that
# imitates an Arabic (Gulf) brand.
PERSIAN_VARIANT_LETTERS = {"ک", "ڪ", "ی", "ھ", "ہ",
                           "ې", "ۍ", "ە"}

# Characters with no visible width: a strong sign of deliberate deception.
INVISIBLE_CHARS = {"​", "‌", "‍", "⁠", "﻿", "­",
                   "‎", "‏", "؜"}

TATWEEL = "ـ"  # ـ kashida, purely decorative


def is_arabic_diacritic(ch: str) -> bool:
    cp = ord(ch)
    return 0x064B <= cp <= 0x065F or cp == 0x0670


def _load_unicode_confusables() -> dict:
    """Load data/confusables.txt (official Unicode list) if it was downloaded."""
    path = Path(__file__).resolve().parent.parent / "data" / "confusables.txt"
    table = {}
    if not path.exists():
        return table
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(";")]
        if len(parts) < 2:
            continue
        src = parts[0].split()
        if len(src) != 1:
            continue
        try:
            source = chr(int(src[0], 16))
            target = "".join(chr(int(h, 16)) for h in parts[1].split())
        except ValueError:
            continue
        # Only keep mappings that fold *into* ASCII; that is what matters for
        # Latin brand names and keeps Arabic handled by our own table.
        if target.isascii():
            table[source] = target.lower()
    return table


UNICODE_CONFUSABLES = _load_unicode_confusables()

# Final single-character table. Order matters: our hand-written tables win.
CHAR_MAP = {}
CHAR_MAP.update(UNICODE_CONFUSABLES)
CHAR_MAP.update(LATIN_LOOKALIKES)
CHAR_MAP.update(ARABIC_LOOKALIKES)
CHAR_MAP.update(ARABIC_DIGITS)
CHAR_MAP.update(PERSIAN_DIGITS)
