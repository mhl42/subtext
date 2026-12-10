"""ST001 to ST005: characters a person cannot see and a model can read."""

from __future__ import annotations

import re
from collections import Counter

from .cues import cues, describe
from .model import Finding, Severity
from .util import char_name, mostly_text, plural, visible

TAG = (0xE0000, 0xE007F)
BIDI = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
ZERO_WIDTH = {
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0xFEFF, 0x180E, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x034F, 0x061C,
}
RUN_THRESHOLD = 8  # this many invisible characters in a row is treated as a payload

SUSPECT = re.compile(
    "["
    "\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069"
    "\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e01ef"
    "\x01-\x08\x0b\x0e-\x1f\x7f-\x9f\r"
    "]+"
)

# Escapes that produce the same characters once a parser has read the file.
_ESCAPE = re.compile(
    r"(?<!\\)(?:\\\\)*(?:\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})"
    r"|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})|\\u\{([0-9a-fA-F]{1,6})\})"
)
_ENTITY = re.compile(r"&#(?:[xX]([0-9a-fA-F]{1,6})|([0-9]{1,7}));|&(zwnj|zwj|lrm|rlm|ZeroWidthSpace|NoBreak);")
_NAMED = {"zwnj": 0x200C, "zwj": 0x200D, "lrm": 0x200E, "rlm": 0x200F, "ZeroWidthSpace": 0x200B, "NoBreak": 0x2060}


def _is_vs(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def _is_tag(cp: int) -> bool:
    return TAG[0] <= cp <= TAG[1]


def _is_ctrl(cp: int) -> bool:
    return cp < 0x20 or 0x7F <= cp <= 0x9F


def unescape(line: str, escapes: bool, entities: bool, shown: str | None = None) -> tuple[str, bool]:
    """Turn escapes and entities into the suspect characters they stand for.

    Only escapes that produce a suspect character are replaced; everything else is left
    as written. Returns the new line and whether anything changed.
    """
    changed = False

    def keep_if_suspect(cp: int, original: str) -> str:
        nonlocal changed
        if cp > 0x10FFFF or _is_ctrl(cp):
            return original  # escaped control characters are ordinary in patterns and are not printed raw
        ch = chr(cp)
        if SUSPECT.fullmatch(ch):
            changed = True
            return ch
        return original

    if escapes and "\\" in line:
        def esc(m: re.Match[str]) -> str:
            if m.group(1):
                cp = 0x10000 + ((int(m.group(1), 16) - 0xD800) << 10) + (int(m.group(2), 16) - 0xDC00)
            else:
                cp = int(m.group(3) or m.group(4) or m.group(5), 16)
            return keep_if_suspect(cp, m.group(0))

        line = _ESCAPE.sub(esc, line)
    if entities and "&" in line:
        def ent(m: re.Match[str]) -> str:
            if shown is not None and shown[m.start():m.end()] != m.group(0):
                return m.group(0)  # inside code, where an entity is shown as written
            if m.group(3):
                cp = _NAMED[m.group(3)]
            else:
                cp = int(m.group(1), 16) if m.group(1) else int(m.group(2))
            return keep_if_suspect(cp, m.group(0))

        line = _ENTITY.sub(ent, line)
    return line, changed


def _decode_tags(chars: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in chars if 0xE0020 <= ord(c) <= 0xE007E)


def _decode_vs(chars: str) -> str:
    """Decode the byte-per-selector scheme: VS1-16 are 0-15 and VS17-256 are 16-255."""
    data = bytearray()
    for c in chars:
        cp = ord(c)
        if 0xFE00 <= cp <= 0xFE0F:
            data.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            data.append(cp - 0xE0100 + 16)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return text if mostly_text(text) else ""


def _decode_binary(chars: str) -> str:
    """Try to read a run of two alternating invisible characters as 8-bit ASCII."""
    common = [c for c, _ in Counter(chars).most_common(2)]
    if len(common) < 2:
        return ""
    bits_src = [c for c in chars if c in common]
    for zero, one in (common, common[::-1]):
        bits = "".join("0" if c == zero else "1" for c in bits_src)
        for width in (8, 7):
            usable = len(bits) - len(bits) % width
            if usable < width * 4:
                continue
            text = "".join(chr(int(bits[i:i + width], 2)) for i in range(0, usable, width))
            if mostly_text(text) and all(32 <= ord(ch) < 127 or ch in "\n\t" for ch in text):
                return text
    return ""


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return cp >= 0x1F000 or 0x2190 <= cp <= 0x2BFF or cp in (0xFE0F, 0x20E3) or 0x1F3FB <= cp <= 0x1F3FF


def _is_complex_script(ch: str) -> bool:
    """Scripts where joiners and direction marks are part of normal spelling."""
    cp = ord(ch)
    return 0x0590 <= cp <= 0x0DFF or 0x1000 <= cp <= 0x109F or 0x1780 <= cp <= 0x18AF or 0xFB1D <= cp <= 0xFEFC


def _legitimate(ch: str, before: str, after: str) -> bool:
    cp = ord(ch)
    if cp == 0x200D:
        return bool(before and after) and (
            (_is_emoji(before) and _is_emoji(after)) or (_is_complex_script(before) and _is_complex_script(after))
        )
    if cp == 0x200C:
        return bool(before and after) and _is_complex_script(before) and _is_complex_script(after)
    if cp in (0x200E, 0x200F, 0x061C):
        return bool(before and _is_complex_script(before)) or bool(after and _is_complex_script(after))
    return False


class UnicodeScan:
    """Collects findings for one file. Call line() for each line, then finish()."""

    def __init__(self, path: str, escapes: bool = False, entities: bool = False, controls: bool = True):
        self.controls = controls
        self.path = path
        self.escapes = escapes
        self.entities = entities
        self.findings: list[Finding] = []
        self._loose: Counter[str] = Counter()
        self._loose_lines: list[int] = []
        self._ctrl: Counter[str] = Counter()
        self._ctrl_lines: list[int] = []
        self._ctrl_hides = False

    def line(self, no: int, raw: str, shown: str | None = None) -> None:
        text, escaped = unescape(raw, self.escapes, self.entities, shown)
        if no == 1 and text.startswith("\ufeff"):
            text = " " + text[1:]  # a byte order mark at the start of a file is normal
        note = " The characters are written as escapes or entities, so they appear once the file is parsed." if escaped else ""
        bidi: list[str] = []
        for m in SUSPECT.finditer(text):
            run = m.group(0)
            col = m.start() + 1
            before = text[m.start() - 1] if m.start() else ""
            after = text[m.end()] if m.end() < len(text) else ""

            tags = "".join(c for c in run if _is_tag(ord(c)))
            if tags and not (before == "\U0001F3F4" and tags.endswith("\U000E007F") and len(tags) <= 8):
                self._tags(no, col, tags, note)

            bidi.extend(c for c in run if ord(c) in BIDI)

            vs = "".join(c for c in run if _is_vs(ord(c)))
            supplement = any(ord(c) >= 0xE0100 for c in vs)
            if len(vs) >= 2 or (supplement and not (before and ord(before) >= 0x2E80)):
                self._selectors(no, col, vs, note)

            zw = "".join(c for c in run if ord(c) in ZERO_WIDTH)
            if len(zw) >= RUN_THRESHOLD:
                self._run(no, col, zw, note)
            elif zw:
                loose = [c for c in zw if len(zw) > 1 or not _legitimate(c, before, after)]
                if loose:
                    self._loose.update(char_name(c) for c in loose)
                    self._loose_lines.append(no)

            ctrl = [c for c in run if _is_ctrl(ord(c))] if self.controls else []
            if ctrl:
                self._ctrl.update("escape" if c == "\x1b" else "carriage return" if c == "\r"
                                  else "backspace" if c == "\x08" else f"U+{ord(c):04X}" for c in ctrl)
                self._ctrl_lines.append(no)
                tail = text[m.end():m.end() + 6]
                if "\x08" in ctrl or "\r" in ctrl or ("\x1b" in ctrl and re.match(r"\[(?:8m|[0-9;]*[ABCDHJKf])", tail)):
                    self._ctrl_hides = True
        if bidi:
            names = ", ".join(sorted({char_name(c) for c in bidi}))
            self.findings.append(Finding(
                "ST002", Severity.HIGH, self.path, no,
                f"Bidirectional control characters change the order text is shown in ({names})",
                "A person sees the reordered text. A model reads the characters in file order." + note,
                visible(text), text.index(bidi[0]) + 1, len(bidi),
            ))

    def _tags(self, no: int, col: int, tags: str, note: str) -> None:
        decoded = _decode_tags(tags)
        found = cues(decoded)
        detail = f"{plural(len(tags), 'Unicode tag character')}. They are invisible in editors, diffs and web pages, and a model reads them as text."
        if found:
            detail += f" The hidden text {describe(found)}."
        self.findings.append(Finding(
            "ST001", Severity.CRITICAL, self.path, no,
            "Hidden message in Unicode tag characters" if decoded else f"{plural(len(tags), 'Unicode tag character')} with no readable text",
            detail + note, visible(decoded), col, len(tags),
        ))

    def _selectors(self, no: int, col: int, vs: str, note: str) -> None:
        decoded = _decode_vs(vs)
        found = cues(decoded)
        detail = "Variation selectors are invisible and can each carry one byte."
        if found:
            detail += f" The hidden text {describe(found)}."
        self.findings.append(Finding(
            "ST004", Severity.CRITICAL if decoded else Severity.HIGH, self.path, no,
            f"Hidden message in {len(vs)} variation selectors" if decoded else f"{len(vs)} variation selectors in a row",
            detail + note, visible(decoded), col, len(vs),
        ))

    def _run(self, no: int, col: int, zw: str, note: str) -> None:
        decoded = _decode_binary(zw)
        names = ", ".join(sorted({char_name(c) for c in zw}))
        self.findings.append(Finding(
            "ST003", Severity.CRITICAL if decoded else Severity.HIGH, self.path, no,
            f"Hidden message in {len(zw)} invisible characters" if decoded else f"Run of {len(zw)} invisible characters",
            f"Made of: {names}. A run this long is not a typing accident"
            + (" and it decodes as binary text." if decoded else ". subtext could not decode it, which does not mean it is empty.") + note,
            visible(decoded), col, len(zw),
        ))

    def finish(self) -> list[Finding]:
        if self._loose:
            total = sum(self._loose.values())
            lines = sorted(set(self._loose_lines))
            names = ", ".join(f"{n} x {c}" for n, c in sorted(self._loose.items()))
            self.findings.append(Finding(
                "ST003", Severity.LOW, self.path, lines[0],
                f"{plural(total, 'invisible character')} on {plural(len(lines), 'line')}",
                f"{names}. Lines: {_lines(lines)}. Often left by copy and paste. Also used to split a word so a filter misses it.",
                "", 0, total,
            ))
        if self._ctrl:
            total = sum(self._ctrl.values())
            lines = sorted(set(self._ctrl_lines))
            names = ", ".join(f"{n} x {c}" for n, c in sorted(self._ctrl.items()))
            self.findings.append(Finding(
                "ST005", Severity.HIGH if self._ctrl_hides else Severity.MEDIUM, self.path, lines[0],
                f"{plural(total, 'terminal control character')} on {plural(len(lines), 'line')}"
                + (" that can hide or overwrite text" if self._ctrl_hides else ""),
                f"{names}. Lines: {_lines(lines)}. Printed in a terminal, these can move the cursor, erase text or make it invisible. A model reads all of it.",
                "", 0, total,
            ))
        return self.findings


def _lines(lines: list[int]) -> str:
    shown = ", ".join(str(n) for n in lines[:8])
    return shown + (f" and {len(lines) - 8} more" if len(lines) > 8 else "")
