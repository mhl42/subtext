"""Render a report as a short summary or as full Markdown."""

from __future__ import annotations

from .model import Kind, Report, Severity
from .rules import RULES
from .util import plural

TOP = 3  # findings shown per file in the short summary


def _summary(report: Report) -> str:
    counts = report.counts()
    parts = [f"{n} {name}" for name, n in counts.items() if n]
    return f"{plural(report.files_read, 'file')} read, " + (", ".join(parts) if parts else "nothing hidden found")


def _skipped(report: Report) -> str:
    parts = []
    if report.skipped_binary:
        parts.append(f"{report.skipped_binary} binary")
    if report.skipped_large:
        parts.append(f"{report.skipped_large} over 1 MB")
    if report.skipped_unreadable:
        parts.append(f"{report.skipped_unreadable} unreadable")
    if report.skipped_folders:
        names = sorted(set(report.skipped_folders))
        shown = ", ".join(names[:4]) + (f" and {len(names) - 4} more" if len(names) > 4 else "")
        parts.append(f"{plural(len(names), 'folder')} skipped by default ({shown}; --all reads them)")
    return ", ".join(parts)


def render_text(report: Report) -> str:
    lines = [f"subtext {report.version} in {report.root}: {_summary(report)}"]
    low_total = low_files = 0
    for fr in report.files:
        loud = [f for f in fr.findings if f.severity is not Severity.LOW]
        low = len(fr.findings) - len(loud)
        low_total += low
        low_files += 1 if low else 0
        if not loud:
            continue
        lines.append("")
        lines.append(fr.path + (f"  ({fr.kind.value})" if fr.kind in (Kind.INSTRUCTIONS, Kind.CONFIG) else ""))
        for f in loud[:TOP]:
            lines.append(f"  {f.severity.value.upper():<9} {f.where:<7} {f.headline}")
        if len(loud) > TOP:
            lines.append(f"  ... {len(loud) - TOP} more")
    if low_total:
        lines.append("")
        lines.append(f"{plural(low_total, 'low finding')} in {plural(low_files, 'file')}. --verbose lists them.")
    skipped = _skipped(report)
    if skipped:
        lines.append("")
        lines.append(f"Not read: {skipped}.")
    return "\n".join(lines) + "\n"


def _code(s: str) -> str:
    return "`" + s.replace("`", "'") + "`"


def render_markdown(report: Report) -> str:
    out = [f"# subtext report for {report.root}", "", f"subtext {report.version}: {_summary(report)}.", ""]
    skipped = _skipped(report)
    if skipped:
        out += [f"Not read: {skipped}.", ""]
    if not report.files:
        out += ["Nothing hidden was found. That is not proof that nothing is there; see the limits in the README.", ""]
    for fr in report.files:
        out += [f"## {fr.path}", "", f"Read as: {fr.kind.value}.", ""]
        for f in fr.findings:
            out.append(f"### {f.severity.value.upper()} {f.rule} line {f.where}: {f.title}")
            out.append("")
            if f.excerpt:
                out += [f"Hidden text, shown here as plain characters: {_code(f.excerpt)}", ""]
            if f.detail:
                out += [f.detail, ""]
            out += [f"Fix: {RULES[f.rule][1]}", ""]
    used = sorted({f.rule for f in report.findings})
    if used:
        out += ["## Rules in this report", "", "| Rule | What it flags |", "| --- | --- |"]
        out += [f"| {r} | {RULES[r][0]} |" for r in used]
        out.append("")
    return "\n".join(out)
