"""Helpers for printing hidden text safely."""

from __future__ import annotations

import unicodedata

NAMES = {
    0x00AD: "soft hyphen",
    0x034F: "combining grapheme joiner",
    0x061C: "Arabic letter mark",
    0x115F: "Hangul filler",
    0x1160: "Hangul filler",
    0x180E: "Mongolian vowel separator",
    0x200B: "zero width space",
    0x200C: "zero width non-joiner",
    0x200D: "zero width joiner",
    0x200E: "left-to-right mark",
    0x200F: "right-to-left mark",
    0x202A: "LRE",
    0x202B: "RLE",
    0x202C: "PDF",
    0x202D: "LRO",
    0x202E: "RLO",
    0x2060: "word joiner",
    0x2061: "invisible function application",
    0x2062: "invisible times",
    0x2063: "invisible separator",
    0x2064: "invisible plus",
    0x2066: "LRI",
    0x2067: "RLI",
    0x2068: "FSI",
    0x2069: "PDI",
    0x3164: "Hangul filler",
    0xFEFF: "zero width no-break space",
    0xFFA0: "halfwidth Hangul filler",
}


def char_name(ch: str) -> str:
    cp = ord(ch)
    return NAMES.get(cp) or unicodedata.name(ch, f"U+{cp:04X}").lower()


def _printable(ch: str) -> bool:
    if ch == " ":
        return True
    cat = unicodedata.category(ch)
    if cat[0] in "CZ":  # control, format, private use, unassigned, separators
        return False
    cp = ord(ch)
    return not (0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF or cp in NAMES)


def visible(text: str, limit: int = 100) -> str:
    """Make text safe to print: nothing invisible survives, and it stays on one line.

    Invisible and control characters become <U+XXXX>. Whitespace is collapsed. Double
    quotes become single quotes so the result can sit inside a quoted excerpt.
    """
    out: list[str] = []
    space = False
    for ch in text:
        if ch in " \t\r\n\f\v":
            space = True
            continue
        if space and out:
            out.append(" ")
        space = False
        if ch == '"':
            out.append("'")
        elif ch == "`":
            out.append("'")
        elif _printable(ch):
            out.append(ch)
        else:
            out.append(f"<U+{ord(ch):04X}>")
    s = "".join(out)
    if len(s) > limit:
        s = s[: limit - 3].rstrip() + "..."
    return s


def plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def mostly_text(s: str) -> bool:
    """True when a decoded payload reads like words rather than noise."""
    if len(s) < 4:
        return False
    good = sum(1 for ch in s if ch.isalnum() or ch in " .,:;!?'\"-_/()[]{}<>@#$%&*+=\\|~`\n\t")
    return good / len(s) >= 0.9 and any(ch.isalpha() for ch in s)
