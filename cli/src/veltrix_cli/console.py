"""Interactive console, in the spirit of msfconsole: `veltrix` alone in a terminal.

Each line is run as a `veltrix` command, in the same process. Built-ins: use, back, banner,
clear, help, exit. `use INV-0001` selects an investigation for the commands that take one.
"""

import contextlib
import os
import shlex
from collections.abc import Callable
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from veltrix_cli.i18n import _
from veltrix_cli.paths import data_dir

ENV = "VELTRIX_INVESTIGATION"
EXIT = {"exit", "quit", "q"}
Runner = Callable[[list[str]], int]
Selector = Callable[[str], str]
# (command, one-line help, sub-commands) for every veltrix command the console can run.
Catalogue = Callable[[], list[tuple[str, str, list[str]]]]


def _history_file() -> Path:
    return data_dir() / "console_history"


def _load_history() -> None:
    try:
        import readline  # noqa: PLC0415 - optional, missing on some platforms
    except ImportError:
        return
    path = _history_file()
    with contextlib.suppress(OSError):
        if path.is_file():
            readline.read_history_file(path)
    readline.set_history_length(1000)


def _save_history() -> None:
    try:
        import readline  # noqa: PLC0415
    except ImportError:
        return
    path = _history_file()
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        readline.write_history_file(path)
        path.chmod(0o600)  # the history can name targets


def prompt_text() -> str:
    selected = os.environ.get(ENV)
    # \001 and \002 tell readline that escape sequences take no width.
    name = "\001\033[4;1;33m\002veltrix\001\033[0m\002"
    if selected:
        return f"{name} (\001\033[1;31m\002{selected}\001\033[0m\002) > "
    return f"{name} > "


def _table() -> Table:
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold #f5c518", no_wrap=True)
    table.add_column()
    return table


def builtins_help(console: Console, catalogue: Catalogue | None = None) -> None:
    console.print(f"[bold]{_('Console commands')}[/bold]")
    table = _table()
    for command, text in (
        ("use INV-0001", _("Select an investigation for the next commands")),
        ("back", _("Clear the selected investigation")),
        ("banner", _("Show the banner again")),
        ("clear", _("Clear the screen")),
        ("help, ?", _("This help")),
        (_("help COMMAND"), _("Full help of a command, e.g. `help collect` or `help evidence seal`")),
        ("exit, quit", _("Leave the console (or Ctrl+D)")),
    ):
        table.add_row(command, text)
    console.print(table)
    if catalogue is None:
        console.print(_("Any other line runs a veltrix command, e.g. `investigation list` or `collect`."))
        return
    console.print()
    console.print(f"[bold]{_('veltrix commands')}[/bold]")
    table = _table()
    for command, text, subcommands in catalogue():
        listed = f"\n[dim]{' · '.join(subcommands)}[/dim]" if subcommands else ""
        table.add_row(command, escape(text) + listed)
    console.print(table, highlight=False)
    console.print(_("Type a command as it is listed, e.g. `investigation list`, without `veltrix` in front."))


def _use(words: list[str], select: Selector, console: Console) -> None:
    if len(words) != 2:
        console.print(_("Usage: use INV-0001"))
        return
    try:
        os.environ[ENV] = select(words[1])
    except Exception as exc:  # reported like any command error
        console.print(f"[red]{_('error:')}[/red] {getattr(exc, 'message', exc)}", highlight=False)


def handle(
    line: str,
    run: Runner,
    select: Selector,
    console: Console,
    show_banner: Callable[[], None],
    catalogue: Catalogue | None = None,
) -> bool:
    """Run one console line. Returns False when the console must stop."""
    try:
        words = shlex.split(line)
    except ValueError as exc:
        console.print(f"[red]{_('error:')}[/red] {exc}", markup=True, highlight=False)
        return True
    if not words:
        return True
    head = words[0].lower()
    if head in EXIT:
        return False
    if head == "use":
        _use(words, select, console)
        return True
    if head in {"help", "?"} and len(words) > 1:
        run([*words[1:], "--help"])
        return True
    simple: dict[str, Callable[[], object]] = {
        "help": lambda: builtins_help(console, catalogue),
        "?": lambda: builtins_help(console, catalogue),
        "back": lambda: os.environ.pop(ENV, None),
        "banner": show_banner,
        "clear": console.clear,
        "console": lambda: console.print(_("You are already in the console.")),
    }
    action = simple.get(head)
    if action is not None:
        action()
    else:
        run(words)
    return True


def loop(
    run: Runner,
    select: Selector,
    console: Console,
    show_banner: Callable[[], None],
    catalogue: Catalogue | None = None,
) -> None:
    _load_history()
    show_banner()
    try:
        while True:
            try:
                line = input(prompt_text())
            except KeyboardInterrupt:
                console.print()
                continue
            except EOFError:
                console.print()
                break
            if not handle(line, run, select, console, show_banner, catalogue):
                break
    finally:
        _save_history()
