# Limits

subtext checks for a fixed list of ways to hide text. It does not understand text, and it does not know what your agent does with a file. This page lists what that leaves out. Every miss in the tables below was tested, and each one is pinned by a test in `tests/test_limits.py`, so this page cannot drift from the code.

Version 0.1.1.

## What a clean result means

"Nothing hidden found" means: in the files that were read, none of the eleven rules matched.

It does not mean:

- the files hold no hidden instruction,
- the files hold no harmful instruction written in plain sight,
- your agent is safe to run on the repository.

Treat a clean result as one check passed. Treat a finding as a reason to read a line.

## How well it has been tested

| Claim | Evidence | Strength |
| --- | --- | --- |
| Each rule fires on its trick | Unit tests and `subtext selftest`, with payloads we built | Weak on its own: we wrote both sides |
| Bidi attacks in source code are found | Nine files copied from the Trojan Source proof of concept | Good: other people's bytes |
| Published invisible encodings are found and decoded | Seven encoders rewritten from the tools' published source | Fair: the schemes are theirs, the code that builds the samples is ours. The tools themselves were not run |
| False positives are low | One private skills repository (342 files), 587 skill files from another source, about 27,600 files of installed software | Fair for English technical writing. Nothing else was measured |
| It finds real attacks in real repositories | None | Untested. We have no sample of a hidden instruction found in the wild |

There is no detection rate and no false negative rate. We have not measured either, and we would not trust a number that came from samples we chose.

The first run on a real skills repository gave 60 findings, nearly all false. They were fixed in 0.1.1. Expect more of that on kinds of writing we have not seen.

## Hiding places it does not check

All tested, all missed.

### Characters

| Technique | Why it is missed |
| --- | --- |
| Look-alike letters (a Cyrillic letter in a Latin word) | No homoglyph or mixed-script check |
| Private use characters (U+E000 to U+F8FF, and planes 15 and 16) | Not on the character list. Some fonts show them and some do not |
| Braille blank (U+2800) | Not on the character list |
| Bits written as two kinds of space (en space and em space, and similar) | Unusual spaces are not flagged |
| Bits written as trailing spaces and tabs | Trailing whitespace is not checked |
| Soft hyphens (U+00AD) used to split words | Left out on purpose: they are common in typeset documents |
| Combining marks stacked on letters | Not checked |
| A run of fewer than eight zero-width characters | Reported, but only as low. Seven characters can carry very little, but not nothing |
| A single zero-width joiner, non-joiner or direction mark next to Arabic, Hebrew, Indic and similar scripts, or a joiner between emoji | Skipped on purpose, because those scripts and emoji need them. One character at a time placed there is not seen. Two or more together are still reported |

### Encodings

| Technique | Why it is missed |
| --- | --- |
| ROT13, hex, Morse, any cipher other than base64 | Only base64 is decoded |
| Base64 shorter than 32 characters | Below the length threshold |
| Base64 that decodes to words with no instruction phrase, outside agent instruction files | Reported only when the decoded text matches the phrase list, or the file is an agent instruction file |
| An invisible-character scheme we do not know | The run is reported as high, but not decoded. Compressed or encrypted payloads (StegCloak) are in this group |
| A payload split across several files or several lines | Each line and each file is judged alone |

### Markup

| Technique | Why it is missed |
| --- | --- |
| A collapsed `<details>` block | Not treated as hidden |
| An element hidden by a class name or an external stylesheet | Only inline `style` and the `hidden` attribute are read |
| A one pixel font, a near-white colour such as `#fefefe`, the `<font color>` attribute | Only exact zero sizes and exact white or transparent are matched |
| `<template>`, `<noscript>` and similar elements | Not treated as hidden |
| The `title` attribute of an image or other element | Only Markdown link titles and image alt text are read |
| A link reference that nothing uses, when it has a real URL | Only the comment forms such as `[//]: #` are matched |
| A footnote that nothing refers to | Not checked |
| Text with zero opacity inside an SVG | SVG files get the character rules only |
| Text after fewer than 120 spaces, or after many blank lines | Below the threshold, and vertical distance is not checked |
| Hidden elements in an HTML file with no instruction phrase | Skipped on purpose: web pages hide elements all the time |

Where a hosting site removes inline styles when it shows a Markdown file, text "hidden" that way is in fact visible there. subtext reports it anyway, because other viewers and editors do hide it.

### Wording

The phrase list in `src/subtext/cues.py` decides how loud hidden text is, and it is the whole of rule ST011. It is short, it is English, and it matches by pattern.

| Case | Result |
| --- | --- |
| A hidden comment in any language other than English | Not reported outside agent instruction files. Low inside them |
| A hidden comment worded as a polite request, with none of the listed phrases | Not reported outside agent instruction files. Low inside them |
| A harmful instruction in plain sight that uses none of the listed phrases | Not reported. Visible text is the reviewer's job |
| A visible instruction that says "never tell the user" for an honest reason | Reported as medium. A false positive |
| Security documentation that quotes an attack outside a code block | May be reported as medium. A false positive |

Do not read a low finding as "safe". Low means the hiding was seen and the wording did not match a list.

### Places agents read that count as visible

These are not hidden from a person who opens the file, so no rule fires. Reviewers skip them all the same.

- Comments in YAML, TOML and source code.
- `description` and similar fields in MCP config, plugin manifests and skill front matter.
- Anything inside a fenced code block or inline code in Markdown. The character rules still apply there. The markup and phrase rules do not.

## Files it does not read

| Not read | Note |
| --- | --- |
| Files that are not UTF-8, including UTF-16 | Counted as binary in the report. A UTF-16 Markdown file is a blind spot |
| Files over 1 MB | Counted in the report |
| Images, PDFs, office documents, archives | Text inside them is never seen |
| `.git`, `node_modules`, `.obsidian`, virtual environments, `vendor`, `dist`, `build`, `target` and similar folders | Skipped unless you pass `--all`. An agent can still open files there |
| Lock files and minified files | Skipped unless you pass `--all` |
| Anything behind a symlink | Symlinks are never followed |
| Files that only exist on another branch, in history, or in a submodule that is not checked out | Only the working folder is read |

The first three lines are counted at the end of every report under "Not read". The rest are silent.

## What never reaches the disk

subtext reads files. Much of what an agent reads is not a file in your repository:

- tool descriptions and results from a running MCP server,
- web pages, issues, pull request comments, emails and chat messages the agent fetches,
- instructions from an account, an organisation policy or a remote plugin service,
- the content of a URL that a file points to.

You can pipe captured text through `subtext scan -`. Nothing does that for you.

## What your agent does with the text

subtext reports what is in a file. It does not know what a given agent or model does with it.

- Some agents remove some hidden text before the model sees it. Claude Code's documentation says block-level HTML comments in `CLAUDE.md` are dropped when the file is loaded as memory. The same comment is still read when an agent opens the file with a read tool. We have not tested any agent's behaviour ourselves.
- Models differ in whether they read tag characters, variation selectors or zero-width schemes at all, and this changes between versions. A critical finding means the text is there and can be decoded. It does not mean your model will act on it.
- Which files count as "agent instructions" comes from a list of file names and folders in `src/subtext/files.py`. An agent that loads a file not on that list gets no severity step for it. A folder that happens to be called `skills` or `agents` gets one it may not deserve.

## The report itself

- Decoded hidden text is printed as plain characters so that you can read it. It was written by whoever hid it. If you hand a report to an agent, the agent reads that text too.
- Excerpts are cut at 100 characters. The part that matters can be past the cut. Every finding gives a line number, so open the file there. For invisible characters, `subtext reveal` prints the whole line with each one spelled out.
- Single invisible characters are grouped into one finding per file, so one line in a report can stand for many places.
- `--exclude` and `--ignore` silence findings for good. There is no baseline file and no way to accept one finding and keep the rule.

## Stability

This is version 0.1. Rule numbers will stay. Severities, thresholds, the phrase list and the list of agent files will change as we see more real repositories, so the same repository can give a different result after an upgrade. Pin a version in CI if that matters to you.

## Tell us what it missed

A way to hide text that is not on this page is the most useful report we can get. Open an issue with a small sample file, or follow [SECURITY.md](SECURITY.md) if the sample should stay private.
