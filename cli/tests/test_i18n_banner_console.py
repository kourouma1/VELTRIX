import ast
import json
import os
import re
import string
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console

from veltrix_cli import i18n
from veltrix_cli.banner import BannerStats, gather_stats, render
from veltrix_cli.console import ENV, handle
from veltrix_cli.i18n_fr import DYNAMIC, FR
from veltrix_cli.launcher import _lang_from_argv

SOURCE = Path(__file__).resolve().parents[1] / "src" / "veltrix_cli"


# Errors of the network layer and of plugins are stored on runs as data: they stay in English.
DATA_ERRORS = ("net.py", "plugins")


def _constant(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _shown_error(node: ast.Call, path: Path) -> bool:
    name = node.func.id if isinstance(node.func, ast.Name) else ""
    relative = path.relative_to(SOURCE).parts
    internal = name in {"TypeError", "ValueError", "RuntimeError", "KeyError"}
    return (name.endswith("Error") or name == "CollectionRefused") and not internal and relative[0] not in DATA_ERRORS


def _literals() -> set[str]:
    found = set()
    for path in SOURCE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id in {"_", "N_"} and node.args and (text := _constant(node.args[0])):
                found.add(text)
            elif _shown_error(node, path):
                texts = [_constant(node.args[0]) if node.args else None]
                texts += [_constant(k.value) for k in node.keywords if k.arg == "hint"]
                found |= {t for t in texts if t}
    for path in SOURCE.rglob("*.j2"):  # report templates call _("...") too
        found |= set(re.findall(r'_\("((?:[^"\\]|\\.)*)"\)', path.read_text(encoding="utf-8")))
    return found


def _fields(text: str) -> set[str]:
    return {name for _, name, _, _ in string.Formatter().parse(text) if name}


def test_every_text_has_a_french_translation() -> None:
    missing = sorted((_literals() | set(DYNAMIC)) - set(FR))
    assert missing == []


def test_placeholders_match() -> None:
    assert [k for k, v in FR.items() if _fields(k) != _fields(v)] == []


def test_no_unused_translation() -> None:
    assert sorted(set(FR) - _literals() - set(DYNAMIC)) == []


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"VELTRIX_LANG": "fr"}, "fr"),
        ({"VELTRIX_LANG": "EN"}, "en"),
        ({"LANG": "fr_FR.UTF-8"}, "fr"),
        ({"LANG": "de_DE.UTF-8"}, "en"),
        ({"LC_ALL": "fr_CA.UTF-8", "LANG": "en_US.UTF-8"}, "fr"),
        ({}, "en"),
    ],
)
def test_detection(env: dict[str, str], expected: str, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("VELTRIX_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert i18n.detect() == expected


def test_language_from_profile(run, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    assert run("config", "set", "language", "fr").exit_code == 0
    for name in ("VELTRIX_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        monkeypatch.delenv(name, raising=False)
    assert i18n.detect() == "fr"


def test_lang_argument() -> None:
    assert _lang_from_argv(["--lang", "fr", "version"]) == "fr"
    assert _lang_from_argv(["--lang=en"]) == "en"
    assert _lang_from_argv(["config", "set", "--", "--lang", "fr"]) is None
    assert _lang_from_argv(["version"]) is None


def _cli(*args: str, **env: str) -> subprocess.CompletedProcess[str]:
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("VELTRIX_LANG", "LC_", "LANG"))}
    clean.update({"COLUMNS": "120", "LANG": "C.UTF-8", **env})
    return subprocess.run(  # noqa: S603 - fixed arguments, our own module
        [sys.executable, "-m", "veltrix_cli", *args], capture_output=True, text=True, env=clean, check=False
    )


def test_french_help_end_to_end() -> None:
    result = _cli("--lang", "fr", "--help")
    assert result.returncode == 0
    for text in ("Utilisation : veltrix", "Commandes", "Collecter sur les cibles", "Afficher cette aide et quitter"):
        assert text in result.stdout
    english = _cli("--help")
    assert "Usage: veltrix" in english.stdout and "Commands" in english.stdout


def test_french_help_from_environment() -> None:
    result = _cli("collect", "--help", VELTRIX_LANG="fr")
    assert "Seulement ce plugin" in result.stdout


def _render(stats: BannerStats, width: int = 100) -> str:
    console = Console(record=True, width=width, color_system=None)
    render(console, stats)
    return console.export_text()


def test_banner_shows_real_figures() -> None:
    text = _render(BannerStats(plugins=5, modules_available=3, active_investigations=2))
    assert "veltrix v" in text and "5 plugins · 3/12 modules available" in text
    assert "2 active investigation(s)" in text and "Authorized use only" in text
    assert "VELTRIX tip: " in text
    assert "? plugins" in _render(BannerStats(None, None, None))  # unknown, never invented


def test_banner_fits_narrow_terminals() -> None:
    text = _render(BannerStats(1, 1, 0), width=30)
    assert "VELTRIX OSINT" in text  # no font fits: plain title


def test_banner_does_not_create_a_database(isolated: Path) -> None:
    stats = gather_stats(None, [])
    assert stats.active_investigations == 0
    assert not (isolated / "data" / "veltrix.db").exists()


def test_banner_command_is_silent_in_json(run) -> None:  # type: ignore[no-untyped-def]
    result = run("--json", "banner")
    assert result.exit_code == 0 and result.stdout == "" and result.stderr == ""


def test_console_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV, raising=False)
    ran: list[list[str]] = []
    console = Console(record=True, width=100, color_system=None)

    def run(words: list[str]) -> int:
        ran.append(words)
        return 0

    def select(ref: str) -> str:
        if ref == "9":
            raise LookupError("no such investigation")
        return "INV-0001"

    banners: list[int] = []
    assert handle("use 1", run, select, console, lambda: banners.append(1))
    assert os.environ[ENV] == "INV-0001"
    assert handle("use 9", run, select, console, lambda: None)
    assert os.environ[ENV] == "INV-0001"  # unchanged on error
    assert handle("back", run, select, console, lambda: None)
    assert ENV not in os.environ
    assert handle("--json investigation list", run, select, console, lambda: None)
    assert handle("banner", run, select, console, lambda: banners.append(1))
    assert handle('collect -t "unterminated', run, select, console, lambda: None)  # reported, not run
    assert handle("", run, select, console, lambda: None)
    assert handle("console", run, select, console, lambda: None)
    assert not handle("exit", run, select, console, lambda: None)
    assert ran == [["--json", "investigation", "list"]]
    assert banners == [1]
    assert re.search(r"no such investigation", console.export_text())


def test_console_help_lists_every_command(monkeypatch: pytest.MonkeyPatch) -> None:
    from veltrix_cli.app import app, catalogue  # noqa: PLC0415

    ran: list[list[str]] = []
    console = Console(record=True, width=200, color_system=None)

    def run(words: list[str]) -> int:
        ran.append(words)
        return 0

    rows = catalogue()
    names = {name for name, _text, _subs in rows}
    registered = {c.name for c in app.registered_commands} | {g.name for g in app.registered_groups}
    assert names == registered - {"console", "banner"}  # the console lists itself and its banner apart
    evidence = next(subs for name, _text, subs in rows if name == "evidence")
    assert {"seal", "verify", "timestamp", "tsa"} <= set(evidence)
    assert all(text for _name, text, _subs in rows)

    assert handle("help", run, str, console, lambda: None, catalogue)
    text = console.export_text()
    assert all(name in text for name in names) and "seal-check" in text and "use INV-0001" in text
    assert handle("help evidence seal", run, str, console, lambda: None, catalogue)
    assert handle("? collect", run, str, console, lambda: None, catalogue)
    assert ran == [["evidence", "seal", "--help"], ["collect", "--help"]]


def test_console_needs_a_terminal(run) -> None:  # type: ignore[no-untyped-def]
    assert run("console").exit_code == 2


def test_errors_are_translated_but_json_stays_english(run, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(i18n, "language", lambda: "fr")
    result = run("observations", "list", "99")
    assert "l'investigation INV-0099 n'existe pas" in result.stderr
    assert "Listez-les avec `veltrix investigation list`." in result.stderr
    as_json = run("--json", "observations", "list", "99")
    assert json.loads(as_json.stderr)["error"] == "investigation INV-0099 does not exist"


def test_error_template_keeps_values_out_of_the_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    from veltrix_cli.errors import ValidationError  # noqa: PLC0415

    error = ValidationError("'{value}' is not an IP address", value="{oops}")
    assert error.message == "'{oops}' is not an IP address"  # a value is never read as a template
    monkeypatch.setattr(i18n, "language", lambda: "fr")
    assert error.localized() == ("'{oops}' n'est pas une adresse IP", None)
    assert ValidationError("unknown wording").localized() == ("unknown wording", None)


@pytest.mark.parametrize(
    ("english", "french"),
    [
        ("No such option: -o", "Option inconnue : -o"),
        ("Missing argument 'REF'.", "Argument manquant : 'REF'."),
        ("Missing option '--message' / '-m'.", "Option manquante : '--message' / '-m'."),
        ("Got unexpected extra argument (extra)", "Argument(s) en trop : (extra)"),
        (
            "Invalid value for '--format' / '-F': Value error, 'xml' is not one of 'json', 'md'.",
            "Valeur invalide pour '--format' / '-F' : 'xml' n'est pas parmi 'json', 'md'.",
        ),
        (
            "No such command 'collet'. Did you mean 'collect'?",
            "Commande inconnue : 'collet'. Vouliez-vous dire 'collect' ?",
        ),
        ("Option '--limit' requires an argument.", "L'option '--limit' attend une valeur."),
        ("Something Typer added later", "Something Typer added later"),
    ],
)
def test_typer_usage_errors_in_french(english: str, french: str) -> None:
    assert i18n.translate_usage(english) == french
