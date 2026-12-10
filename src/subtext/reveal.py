"""Show the lines of a file that hold invisible characters, with those characters spelled out."""

from __future__ import annotations

import re

from .unicode_rules import SUSPECT, _decode_tags, _is_tag


_SPACE = re.compile(r"[^\S ]")


def _spell(run: str) -> str:
    out: list[str] = []
    tags = ""
    for ch in run:
        if _is_tag(ord(ch)):
            tags += ch
            continue
        if tags:
            out.append(f"<TAGS:{_decode_tags(tags)}>")
            tags = ""
        out.append(f"<U+{ord(ch):04X}>")
    if tags:
        out.append(f"<TAGS:{_decode_tags(tags)}>")
    return "".join(out)


def reveal(text: str) -> str:
    """Return each affected line as `number: text`, safe to print anywhere."""
    out: list[str] = []
    for no, line in enumerate(text.split("\n"), 1):
        if line.endswith("\r"):
            line = line[:-1]
        if no == 1 and line.startswith("\ufeff"):
            line = line[1:]
        if SUSPECT.search(line):
            shown = SUSPECT.sub(lambda m: _spell(m.group(0)), line)
            out.append(f"{no}: " + _SPACE.sub(" ", shown))
    return "\n".join(out) + ("\n" if out else "")
