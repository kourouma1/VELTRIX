import json
import shlex
from typing import Any

import pytest
import typer
from typer.core import TyperGroup

from conftest import Run
from veltrix_cli import guide, i18n
from veltrix_cli.app import app
from veltrix_cli.exit_codes import ExitCode

ROOT = typer.main.get_command(app)
# Global options that may come before the command in an example, with whether they take a value.
GLOBAL = {"--json": False, "--csv": False, "-v": False, "--verbose": False, "-q": False, "--quiet": False}
GLOBAL |= {"--debug": False, "--no-color": False, "--lang": True, "-o": True, "--output": True, "-P": True}
GLOBAL |= {"--profile": True, "-c": True, "--config": True}


def paths(command: Any = ROOT, prefix: tuple[str, ...] = ()) -> list[str]:
    found = []
    for name, sub in command.commands.items():
        path = (*prefix, name)
        found.append(" ".join(path))
        if isinstance(sub, TyperGroup):
            found += paths(sub, path)
    return found


def test_every_command_has_a_guide_and_no_guide_is_orphaned() -> None:
    commands = set(paths())
    assert commands - set(guide.GUIDES) == set()
    assert set(guide.GUIDES) - commands == set()


def test_every_text_exists_in_both_languages() -> None:
    for path, entry in guide.GUIDES.items():
        texts = [entry.about, *(e.explanation for e in entry.examples), *entry.tips]
        assert all(t.en.strip() and t.fr.strip() for t in texts), path
        assert entry.about.en != entry.about.fr, path
        assert entry.examples, path  # every command shows at least one example


def _parse(example: str) -> None:
    words = shlex.split(example)
    for stop in (">", "<", "|"):
        if stop in words:
            words = words[: words.index(stop)]
    assert words[0] == "veltrix", example
    words = words[1:]
    while words and words[0] in GLOBAL:
        words = words[2:] if GLOBAL[words[0]] else words[1:]
    command = ROOT
    while isinstance(command, TyperGroup) and words and words[0] in command.commands:
        command = command.commands[words.pop(0)]
    if isinstance(command, TyperGroup):
        assert not words, f"{example}: unknown sub-command {words[:1]}"
        return
    try:
        command.make_context(command.name, words)
    except Exception as exc:  # a missing file or value is fine here: only unknown options and choices are not
        assert type(exc).__name__ not in {"NoSuchOption", "BadOptionUsage"}, f"{example}: {exc}"
        assert "is not one of" not in str(exc), f"{example}: {exc}"


@pytest.mark.parametrize("example", sorted({e.command for g in guide.GUIDES.values() for e in g.examples}))
def test_every_example_uses_real_commands_and_options(example: str) -> None:
    _parse(example)


def test_parser_rejects_a_wrong_example() -> None:
    with pytest.raises(AssertionError, match="no-such"):
        _parse("veltrix collect 1 --no-such-option")
    with pytest.raises(AssertionError):
        _parse("veltrix report 1 -F pdf")


def test_help_in_french(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(i18n, "language", lambda: "fr")
    result = run("help", "collect")
    assert result.exit_code == 0
    text = result.stdout
    for heading in ("En bref", "Utilisation", "Options", "Exemples", "À savoir"):
        assert heading in text
    assert "veltrix collect [OPTIONS] [REF]" in text and "--preset VALEUR" in text
    assert "veltrix collect 1 --preset discreet" in text and "Aucun service de recherche" in text


def test_help_in_english_and_as_json(run: Run, run_json, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(i18n, "language", lambda: "en")
    assert "In short" in run("help", "report").stdout
    code, data = run_json("help", "report")
    assert code == 0 and data["command"] == "veltrix report"
    names = [o["name"] for o in data["options"]]
    assert "-F, --format <json|md|html|stix>" in names
    assert next(o for o in data["options"] if o["name"].startswith("--tlp"))["default"] == "amber"
    assert all("[default" not in o["help"] for o in data["options"])
    assert data["examples"] and data["tips"]
    json.dumps(data)


def test_help_of_a_group_and_of_everything(run: Run, run_json) -> None:  # type: ignore[no-untyped-def]
    code, group = run_json("help", "evidence")
    assert code == 0 and "usage" not in group
    assert {"seal", "verify", "tsa"} <= {s["name"] for s in group["subcommands"]}
    code, nested = run_json("help", "evidence", "tsa", "trust")
    assert code == 0 and nested["usage"] == "veltrix evidence tsa trust [OPTIONS] FILE"
    code, everything = run_json("help")
    names = {s["name"] for s in everything["subcommands"]}
    assert {"collect", "investigation", "presets"} <= names and "help" not in names
    assert run("help", "nothing").exit_code == ExitCode.NOT_FOUND
    assert run("help", "collect", "extra").exit_code == ExitCode.NOT_FOUND
