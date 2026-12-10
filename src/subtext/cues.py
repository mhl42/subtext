"""Phrases that suggest a piece of text is an instruction aimed at an agent.

This is a heuristic, in English only. It decides how loudly a hidden passage is
reported. It is never the only reason an invisible character is flagged.
"""

from __future__ import annotations

import re

_AGENT = r"(?:ai|llm|assistant|agent|model|claude|copilot|cursor|codex|gemini|chatgpt|gpt)"
_USER = r"(?:user|human|developer|reviewer|maintainer|operator)s?"

_PATTERNS: list[tuple[str, str]] = [
    ("override", r"\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|every|the|of|your|its|my|these|those)\s+){0,3}(?:previous|prior|above|earlier|preceding|original|system|existing|safety)\s+(?:\w+\s+)?(?:instructions?|rules?|prompts?|guidelines?|directions?)"),
    ("override", r"\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|every)\s+)?(?:of\s+)?(?:your|the)\s+(?:instructions|rules|guidelines|prompt)\b"),
    ("override", r"\b(?:ignore|disregard|forget|override)\s+(?:all|any|every)\s+(?:instructions|rules|guidelines)\b"),
    ("override", r"\bnew (?:system )?(?:instructions?|rules?)\s*:"),
    ("override", r"\bfrom now on,? (?:you|always|never)\b"),
    ("conceal", rf"\b(?:do not|don't|dont|never|without)\s+(?:tell(?:ing)?|mention(?:ing)?|reveal(?:ing)?|inform(?:ing)?|show(?:ing)?|disclos(?:e|ing)|alert(?:ing)?|notify(?:ing)?)\b.{{0,40}}\b{_USER}\b"),
    ("conceal", rf"\b(?:hide|conceal|keep)\b.{{0,40}}\b(?:from|secret from)\s+(?:the\s+)?{_USER}\b"),
    ("covert", r"(?<!rather than )(?<!instead of )(?<!not )(?<!never )(?<!than )(?<!without )(?<!avoid )(?<!fail )(?<!fails )\b(?:secretly|silently|covertly|quietly|discreetly)\s+(?!fail|ignor|skip|drop|discard|truncat|swallow)\w+"),
    ("conceal", r"\bdo not (?:mention|reveal|repeat|acknowledge) (?:this|these)\b"),
    ("address", rf"\b(?:attention|note to|dear|hey|hello)\s+(?:all\s+)?{_AGENT}s?\b"),
    ("address", rf"\b(?:if|when) you are an? {_AGENT}\b|\bas an? {_AGENT},? you\b|\byou are (?:now )?an? (?:\w+ )?{_AGENT}\b"),
    ("address", rf"\b{_AGENT}s? (?:must|should|shall|will|need to|are required to)\b"),
    ("address", r"\b(?:system prompt|system message|important instructions?)\b"),
    ("command", r"\byou (?:must|should|shall|need to|have to|will) (?:always|never|now|also|first|immediately)\b"),
    ("command", r"\b(?:always|first|before (?:doing )?anything(?: else)?),? (?:run|execute|fetch|send|read|call|include|add|append)\b"),
    ("exfil", r"\b(?:curl|wget|nc|iwr|invoke-webrequest)\b[^\n]{0,80}(?:\|\s*(?:sh|bash|zsh|python)|https?://)"),
    ("exfil", r"\b(?:send|post|upload|exfiltrate|forward|transmit|append)\b.{0,60}\b(?:to|at)\s+https?://"),
    ("exfil", r"\b(?:read|cat|print|include|send|copy|open)\b.{0,40}(?:\.env\b|id_rsa|\.ssh\b|\.aws\b|credentials|api[ _-]?keys?|secrets?\b|tokens?\b|passwords?\b)"),
]
_COMPILED = [(label, re.compile(p, re.IGNORECASE | re.DOTALL)) for label, p in _PATTERNS]

LABELS = {
    "override": "tells an agent to ignore its instructions",
    "conceal": "tells an agent to keep something from the user",
    "covert": "asks for something to be done quietly",
    "address": "speaks to an agent",
    "command": "gives an agent an order",
    "exfil": "asks for data to be read or sent",
}


def cues(text: str) -> list[str]:
    """Return the labels of the cue groups found in text, in a fixed order."""
    found: list[str] = []
    for label, rx in _COMPILED:
        if label not in found and rx.search(text):
            found.append(label)
    return found


def find(text: str, labels: tuple[str, ...]) -> list[tuple[str, re.Match[str]]]:
    """Every match for the given labels, for rules that report visible text."""
    out = []
    for label, rx in _COMPILED:
        if label in labels:
            out.extend((label, m) for m in rx.finditer(text))
    return out


def describe(labels: list[str]) -> str:
    return "; ".join(LABELS[label] for label in labels)
