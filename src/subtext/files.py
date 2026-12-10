"""Find the files to read and say how each one reaches an agent."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Iterator

from .model import Kind

MAX_BYTES = 1_000_000

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "site-packages",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "target", "vendor",
    ".next", ".nuxt", ".gradle", ".idea", "coverage", ".obsidian",
}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".lock")
SKIP_NAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock", "Cargo.lock", "go.sum"}

MARKDOWN_SUFFIXES = {".md", ".mdx", ".mdc", ".markdown"}
HTML_SUFFIXES = {".html", ".htm"}
CONFIG_SUFFIXES = {".json", ".jsonc", ".yaml", ".yml", ".toml"}
TEXT_SUFFIXES = {".txt", ".rst", ".adoc"}

_INSTRUCTION_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", "skill.md",
    ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md", "conventions.md",
    "llms.txt", "llms-full.txt", ".goosehints", "guidelines.md",
}
_INSTRUCTION_DIRS = (
    ".claude/commands/", ".claude/agents/", ".claude/skills/", ".claude/rules/", ".claude/output-styles/",
    ".cursor/rules/", ".cursor/commands/", ".windsurf/rules/", ".clinerules/", ".roo/rules/", ".kiro/steering/",
    ".github/instructions/", ".github/prompts/", ".github/chatmodes/", ".github/agents/",
    ".codex/prompts/", ".codex/skills/", ".gemini/commands/", ".agents/", "skills/", "commands/", "agents/",
)
_CONFIG_NAMES = {
    ".mcp.json", "mcp.json", "claude_desktop_config.json", "plugin.json", "marketplace.json", "hooks.json",
    ".aider.conf.yml",
}
_CONFIG_DIRS = (".claude/", ".codex/", ".gemini/", ".cursor/", ".claude-plugin/", ".codex-plugin/")

# Folders in the home directory that hold instructions agents load for every project.
USER_PATHS = (
    ".claude/CLAUDE.md", ".claude/skills", ".claude/commands", ".claude/agents", ".claude/rules",
    ".claude/plugins", ".claude/output-styles",
    ".codex/AGENTS.md", ".codex/AGENTS.override.md", ".codex/prompts", ".codex/skills", ".codex/plugins",
    ".gemini/GEMINI.md", ".gemini/commands", ".gemini/extensions",
    ".cursor/rules", ".cursor/mcp.json", ".cursor/commands",
    ".codeium/windsurf/memories",
    ".config/goose/.goosehints",
)


def classify(rel: str) -> Kind:
    """Classify a file by its path relative to the scan root, with forward slashes."""
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    padded = "/" + low
    suffix = os.path.splitext(name)[1]
    if name in _INSTRUCTION_NAMES or name.endswith((".instructions.md", ".prompt.md", ".chatmode.md", ".agent.md")):
        return Kind.INSTRUCTIONS
    if suffix in MARKDOWN_SUFFIXES | TEXT_SUFFIXES | {""} and any("/" + d in padded for d in _INSTRUCTION_DIRS):
        return Kind.INSTRUCTIONS
    if name in _CONFIG_NAMES:
        return Kind.CONFIG
    if suffix in CONFIG_SUFFIXES and any("/" + d in padded for d in _CONFIG_DIRS):
        return Kind.CONFIG
    if suffix in MARKDOWN_SUFFIXES | TEXT_SUFFIXES | HTML_SUFFIXES or name.startswith(("readme", "contributing")):
        return Kind.DOCS
    return Kind.OTHER


def is_markdown(rel: str, kind: Kind) -> bool:
    suffix = os.path.splitext(rel.lower())[1]
    if suffix in MARKDOWN_SUFFIXES:
        return True
    return kind is Kind.INSTRUCTIONS and suffix not in CONFIG_SUFFIXES | HTML_SUFFIXES


def is_html(rel: str) -> bool:
    return os.path.splitext(rel.lower())[1] in HTML_SUFFIXES


def is_config(rel: str) -> bool:
    return os.path.splitext(rel.lower())[1] in CONFIG_SUFFIXES


def walk(root: Path, excludes: list[str], include_all: bool = False) -> Iterator[Path]:
    """Yield the files under root, in a stable order. Symlinks are not followed."""
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        keep = []
        for d in sorted(dirnames):
            rel = (here / d).relative_to(root).as_posix()
            if not include_all and d in SKIP_DIRS:
                continue
            if _excluded(rel + "/", excludes) or (here / d).is_symlink():
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = here / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink() or not path.is_file():
                continue
            if not include_all and (name in SKIP_NAMES or name.lower().endswith(SKIP_SUFFIXES)):
                continue
            if _excluded(rel, excludes):
                continue
            yield path


def _excluded(rel: str, excludes: list[str]) -> bool:
    for pattern in excludes:
        p = pattern.rstrip("/")
        if fnmatch.fnmatch(rel.rstrip("/"), p) or fnmatch.fnmatch(rel, pattern) or rel.startswith(p + "/"):
            return True
    return False


def read_text(path: Path) -> tuple[str | None, str]:
    """Return (text, reason). Text is None when the file is skipped; reason says why."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return None, "large"
        data = path.read_bytes()
    except OSError:
        return None, "unreadable"
    if b"\x00" in data:
        return None, "binary"
    try:
        return data.decode("utf-8"), ""
    except UnicodeDecodeError:
        return None, "binary"
