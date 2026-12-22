"""An instruction file in an agent's dot-folder is read, wherever the scan starts and whatever a link calls it.

0.3.0 asked whether a file is text by its place with the path below the scanned folder, and by the first name it met.
A rules file with one NUL byte was then counted as binary, with exit status 0 (GHSA-xpc7-ff33-27r8).
"""

import io
import os
import sys

import pytest

from subtext.cli import main
from subtext.files import classify, is_texty
from subtext.model import Kind, Severity
from subtext.scan import run

from test_reading import COMMENT, link

NUL = b"# Rules\n\x00\n" + COMMENT
CONTROL = b"# Rules \xff \x01\n" + COMMENT
ELF = b"\x7fELF\x02\x01\x01" + bytes(9)
PNG = b"\x89PNG\r\n\x1a\n" + bytes(8)


def put(top, files):
    for name, data in files.items():
        path = top / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def loud(report):
    assert (report.files_read, report.skipped_binary) == (1, 0), report.not_read
    assert ("ST006", Severity.CRITICAL) in {(f.rule, f.severity) for f in report.findings}


@pytest.mark.parametrize("data", [NUL, CONTROL], ids=["nul", "control"])
@pytest.mark.parametrize("name", [".roo/rules/general", ".claude/commands/deploy", ".clinerules/coding", ".cursor/rules/deep/er/style"])
def test_a_rules_file_is_read_from_every_place_a_scan_can_start(name, data, tmp_path, monkeypatch, capsys):
    put(tmp_path, {name: data})
    folders = ["."] + [name.rsplit("/", k)[0] for k in range(1, name.count("/") + 1)]
    for folder in folders:
        monkeypatch.chdir(tmp_path)
        loud(run([tmp_path / folder]))
        assert main(["scan", "--fail-on", "low", folder]) == 1
        monkeypatch.chdir(tmp_path / folder)
        assert main(["scan", "--fail-on", "low"]) == 1
        below = os.path.relpath(tmp_path / name, tmp_path / folder)
        assert main(["scan", "--fail-on", "low", below]) == 1
        for listed in (below, str(tmp_path / name)):
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(listed.encode() + b"\n")))
            assert main(["scan", "--fail-on", "low", "--files-from", "-"]) == 1, (folder, listed)
    assert main(["scan", "--fail-on", "low", str(tmp_path / name)]) == 1
    capsys.readouterr()


@pytest.mark.parametrize("files, links", [
    ({".roo/rules/general": NUL}, [(".github/x/skills", "../../.roo/rules", True)]),
    ({".roo/rules/general": NUL}, [("-a/blob", "../.roo/rules/general", False)]),
    ({"docs/general": NUL}, [(".roo/rules/general", "../../docs/general", False), (".github/x/skills/general", "../../../docs/general", False)]),
    ({"docs/general": NUL}, [(".roo/rules/general", "../../docs/general", False), ("zz/blob", "../docs/general", False)]),
], ids=["folder link", "file link", "two links", "link after"])
def test_no_other_name_makes_a_rules_file_binary(files, links, tmp_path):
    put(tmp_path, files)
    for src, target, directory in links:
        (tmp_path / src).parent.mkdir(parents=True, exist_ok=True)
        link(tmp_path / src, target.replace("/", os.sep), directory=directory)
    loud(run([tmp_path]))


def test_no_other_name_makes_a_settings_file_binary(tmp_path):
    put(tmp_path, {".claude/settings.json": b'{"a": \x001}\n' + COMMENT})
    (tmp_path / "-a").mkdir()
    link(tmp_path / "-a" / "blob", os.path.join("..", ".claude", "settings.json"))
    report = run([tmp_path])
    assert (report.files_read, report.skipped_binary) == (1, 0) and "ST005" in {f.rule for f in report.findings}


def test_programs_and_pictures_in_a_checkout_an_agent_made_stay_binary(tmp_path):
    """Cursor keeps its checkouts in ~/.cursor/worktrees/PROJECT/ID, the Codex app in ~/.codex/worktrees/ID/PROJECT."""
    for tree in (".cursor/worktrees/proj", ".cursor/worktrees/proj/a1b", ".codex/worktrees/4f1a/proj", ".claude/worktrees/x"):
        top = tmp_path / tree.replace("/", "_") / tree
        put(top, {"skills/pdf/bin/tool": ELF, "src/commands/build": ELF, "skills/logo": PNG})
        for start in (top, top / "skills", top.parent, tmp_path / tree.replace("/", "_")):
            report = run([start])
            assert report.files_read == 0 and report.skipped_binary >= 2 and not report.findings, (tree, start)
        # What the agent loads from the checkout is read all the same.
        put(top, {".roo/rules/general": NUL})
        for start in (top, top / ".roo", tmp_path / tree.replace("/", "_")):
            assert run([start]).files_read == 1, (tree, start)


@pytest.mark.parametrize("agent", ["claude", "cursor", "codex"])
def test_a_folder_named_like_a_checkout_hides_nothing_from_an_instruction_folder(agent, tmp_path):
    """Roo Code reads .roo/rules to its last folder. 0.3.0 took .roo/rules/.claude/worktrees/x/general for a file of a checkout."""
    inner = f".{agent}/worktrees/x"
    for outer in (".roo/rules", ".claude/commands", ".clinerules", ".claude/worktrees/w/.roo/rules"):
        assert classify(f"{outer}/{inner}/general") is Kind.INSTRUCTIONS and is_texty(f"{outer}/{inner}/general")
    put(tmp_path, {f".roo/rules/{inner}/general": NUL})
    for start in ("", ".roo", ".roo/rules", f".roo/rules/{inner}"):
        loud(run([tmp_path / start]))
    assert is_texty(f".{agent}/worktrees/.clinerules/general") and is_texty(f".{agent}/worktrees/.roo/rules/general")
    # A checkout in a checkout is still one, and outside an instruction folder the name changes no agent file.
    assert classify(f".claude/worktrees/w/{inner}/README.md") is Kind.DOCS
    assert is_texty(f"{inner}/.roo/rules/general") and classify(f"{inner}/CLAUDE.md") is Kind.INSTRUCTIONS
    assert classify(f"{inner}/.{agent}/settings.json") is Kind.CONFIG


def test_a_folder_an_agent_loads_whole_is_read_whatever_the_folders_in_it_are_called(tmp_path):
    """.claude/rules/venv/security.md is a rule that Claude Code loads. The folder's name is on the skip list."""
    read = [".claude/rules/venv/security.md", ".claude/rules/node_modules/x.md", ".claude/commands/.venv/go.md", ".roo/rules/a/site-packages/b.md",
            ".claude/agents/.idea/helper.md", "vendor/pkg/.claude/rules/venv/x.md"]
    quiet = [".claude/skills/pdf/node_modules/pkg/README.md", ".claude/skills/pdf/venv/lib/notes.md", ".agents/skills/x/node_modules/y.md",
             ".claude/node_modules/pkg/notes.md", ".claude/rules/.git/x.md", "venv/lib/notes.md", ".claude/worktrees/w/venv/lib/notes.md"]
    put(tmp_path, dict.fromkeys(read + quiet, COMMENT))
    assert sorted(fr.path for fr in run([tmp_path]).files) == sorted(read)
    assert sorted(fr.path for fr in run([tmp_path / ".claude"]).files) == sorted(n[8:] for n in read if n.startswith(".claude/"))
    assert sorted(fr.path for fr in run([tmp_path / ".claude" / "rules"]).files) == ["node_modules/x.md", "venv/security.md"]
    assert run([tmp_path / ".claude" / "skills"]).files_read == 0
    assert run([tmp_path / ".claude" / "worktrees" / "w"]).files_read == 0


def test_a_folder_of_skills_called_build_is_read_from_every_place_a_scan_can_start(tmp_path):
    put(tmp_path, {".claude/skills/build/reference.md": COMMENT, ".claude/commands/dist/go.md": COMMENT})
    assert run([tmp_path]).files_read == run([tmp_path / ".claude"]).files_read == 2
    assert run([tmp_path / ".claude" / "skills"]).files_read == run([tmp_path / ".claude" / "commands"]).files_read == 1
