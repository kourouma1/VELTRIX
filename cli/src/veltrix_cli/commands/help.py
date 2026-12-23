"""`veltrix help [COMMAND…]`: what a command is for, how to use it, with examples.

The usage and the options are read from the command itself, so they are always exact; the
explanation, the examples and the tips come from `veltrix_cli.guide`.
"""

import re
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from typer.core import TyperGroup

from veltrix_cli import context, guide
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.errors import NotFoundError
from veltrix_cli.i18n import _

HIDDEN = {"console", "banner", "help"}  # listed apart in the console; still explained by `help NAME`
GOLD = "bold #f5c518"


def _click_command(root: Any, words: list[str]) -> tuple[Any, typer.Context]:
    """Follow the words down the command tree. Raises NotFoundError on an unknown word."""
    command = root
    context_ = typer.Context(root, info_name="veltrix")
    for word in words:
        if not isinstance(command, TyperGroup) or word not in command.commands:
            raise NotFoundError("unknown command '{name}'", hint="See `veltrix help`.", name=" ".join(words))
        command = command.commands[word]
        context_ = typer.Context(command, info_name=word, parent=context_)
    return command, context_


def catalogue(root: Any) -> list[tuple[str, str, list[str]]]:
    """Every veltrix command with its one-line help and its sub-commands."""
    if not isinstance(root, TyperGroup):
        return []
    rows = []
    for name, command in root.commands.items():
        if command.hidden or name in HIDDEN:
            continue
        subcommands = (
            [s for s, sub in command.commands.items() if not sub.hidden] if isinstance(command, TyperGroup) else []
        )
        rows.append((name, command.get_short_help_str(limit=140), subcommands))
    return rows


N_ = str  # marks a text for translation where it is shown
_TYPE_NAMES = {"<list[str]>": N_("VALUE"), "<str>": N_("VALUE"), "<path>": N_("FILE"), "<file>": N_("FILE")}
_TYPE_NAMES |= {"<int>": "N", "<float>": "N"}
_TYPE_NAMES |= {"<int range>": "N", "<float range>": "N"}


def _options(command: Any, ctx: typer.Context) -> list[dict[str, str]]:
    """Name, help and default of each argument and option, from Typer's own help records."""
    rows = []
    for param in command.params:
        record = param.get_help_record(ctx)
        if getattr(param, "hidden", False) or record is None:
            continue
        names, text = record
        if param.param_type_name == "argument":
            names = str(param.name).upper()
        for raw, label in _TYPE_NAMES.items():
            names = names.replace(raw, _(label))
        # Typer appends the default and the bounds in English: the default is shown apart, the bounds are in the text.
        text = re.sub(r"(\s*\[(?:default: [^\]]*|[-0-9.]*<=?x<=?[-0-9.]*|x[<>]=?[-0-9.]+)\])+\s*$", "", text or "")
        default = param.default
        shown = (
            ""
            if default in (None, False, "", ()) or getattr(param, "is_flag", False)
            else str(getattr(default, "value", default))
        )
        rows.append({"name": names, "help": text, "default": shown})
    return rows


def describe(root: Any, words: list[str]) -> dict[str, Any]:
    """Everything `help` shows about a command, as data (also the `--json` output)."""
    command, ctx = _click_command(root, words)
    path = " ".join(words)
    entry = guide.find(path) if words else None
    data: dict[str, Any] = {"command": " ".join(["veltrix", *words]), "summary": command.get_short_help_str(limit=300)}
    if entry is not None:
        data["about"] = str(entry.about)
    if isinstance(command, TyperGroup):
        data["subcommands"] = [
            {"name": name, "summary": sub.get_short_help_str(limit=140)}
            for name, sub in command.commands.items()
            if not sub.hidden and (words or name not in HIDDEN)
        ]
    else:
        pieces = [p if p == "[OPTIONS]" else p.strip("{}").upper() for p in command.collect_usage_pieces(ctx)]
        data["usage"] = " ".join(["veltrix", *words, *pieces])
        data["options"] = _options(command, ctx)
    if entry is not None:
        data["examples"] = [{"command": e.command, "explanation": str(e.explanation)} for e in entry.examples]
        data["tips"] = [str(t) for t in entry.tips]
    return data


def _pairs(console: Console, title: str, rows: list[tuple[str, str]]) -> None:
    console.print()
    console.print(f"[bold]{title}[/bold]")
    table = Table(show_header=False, box=None, pad_edge=False, padding=(0, 2, 0, 2))
    table.add_column(style="cyan", no_wrap=True)
    table.add_column()
    for name, text in rows:
        table.add_row(escape(name), text)
    console.print(table, highlight=False)


def _section(console: Console, title: str, text: str) -> None:
    console.print()
    console.print(f"[bold]{title}[/bold]")
    console.print(text, highlight=False)


def _option_text(option: dict[str, str]) -> str:
    text = escape(option["help"])
    if option["default"]:
        text += f" [dim]({escape(_('default: {value}').format(value=option['default']))})[/dim]"
    return text


def render(console: Console, root: Any, words: list[str]) -> None:
    data = describe(root, words)
    console.print(f"[{GOLD}]{escape(data['command'])}[/{GOLD}]  {escape(data['summary'])}", highlight=False)
    if about := data.get("about"):
        _section(console, _("In short"), escape(about))
    if usage := data.get("usage"):
        _section(console, _("Usage"), "  " + escape(usage))
    if options := data.get("options"):
        _pairs(console, _("Options"), [(o["name"], _option_text(o)) for o in options])
    if subcommands := data.get("subcommands"):
        _pairs(console, _("Commands"), [(c["name"], escape(c["summary"])) for c in subcommands])
    if examples := data.get("examples"):
        lines = [
            f"  [{GOLD}]{escape(e['command'])}[/{GOLD}]\n      [dim]{escape(e['explanation'])}[/dim]" for e in examples
        ]
        _section(console, _("Examples"), "\n".join(lines))
    if tips := data.get("tips"):
        _section(console, _("Good to know"), "\n".join(f"  • {escape(t)}" for t in tips))
    console.print()
    if subcommands:
        hint = _("More on one of them: `veltrix help {command} NAME`.").format(command=" ".join(words))
        console.print(f"[dim]{escape(hint.replace('  ', ' '))}[/dim]", highlight=False)
    else:
        hint = _("Only the options: `{command} --help`.").format(command=data["command"])
        console.print(f"[dim]{escape(hint)}[/dim]", highlight=False)


@handle_errors
def help_cmd(
    ctx: typer.Context,
    words: Annotated[
        list[str] | None, typer.Argument(help=_("The command, as you would type it, e.g. collect or evidence seal."))
    ] = None,
) -> None:
    state = context.get(ctx)
    root = ctx.find_root().command
    if state.output.json:
        state.output.data(describe(root, words or []))
        return
    render(state.output.out, root, words or [])


HELP = _("Explain a command in plain words, with examples: `veltrix help collect`, `veltrix help evidence seal`.")
