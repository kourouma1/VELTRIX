"""Output of the CLI.

Data goes to stdout (a table for people, JSON for scripts, CSV for spreadsheets); messages, warnings and errors go
to stderr, so `veltrix ... --json | jq` always receives clean JSON. Quiet mode keeps only the
data and the errors.
"""

import csv
import json
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from veltrix_cli.config.model import ColorMode, OutputFormat
from veltrix_cli.i18n import _


def _json_default(value: object) -> object:
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, set | frozenset | tuple):
        return list(value)
    return str(value)


def to_json(data: object) -> str:
    return json.dumps(data, default=_json_default, ensure_ascii=False, indent=2)


# A spreadsheet runs a cell starting with one of these as a formula (CSV injection): such a cell is
# prefixed with an apostrophe, which spreadsheets show as text. Collected values are untrusted.
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "\n")


def csv_cell(value: object) -> str:
    if value is None:
        text = ""
    elif isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, datetime | date):
        text = value.isoformat()
    elif isinstance(value, list | tuple | set | frozenset):
        text = "; ".join(str(v) for v in value)
    elif isinstance(value, dict):
        text = json.dumps(value, default=_json_default, ensure_ascii=False, sort_keys=True)
    else:
        text = str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def write_csv(rows: Sequence[Mapping[str, Any]], keys: Sequence[str]) -> None:
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(keys)
    for row in rows:
        writer.writerow([csv_cell(row.get(key)) for key in keys])


@dataclass
class Output:
    format: OutputFormat = "table"
    quiet: bool = False
    verbose: bool = False
    color: ColorMode = "auto"
    out: Console = field(init=False)
    err: Console = field(init=False)

    def __post_init__(self) -> None:
        force = {"always": True, "never": False}.get(self.color)
        no_color = self.color == "never"
        self.out = Console(file=sys.stdout, force_terminal=force, no_color=no_color, soft_wrap=True, highlight=False)
        self.err = Console(file=sys.stderr, force_terminal=force, no_color=no_color, soft_wrap=True, highlight=False)

    @property
    def json(self) -> bool:
        return self.format == "json"

    @property
    def csv(self) -> bool:
        return self.format == "csv"

    # -- data (stdout) -----------------------------------------------------------------------

    def data(self, payload: object) -> None:
        """Raw data: JSON in JSON mode, a key/value table otherwise."""
        if self.json:
            sys.stdout.write(to_json(payload) + "\n")
        elif self.csv and isinstance(payload, list) and all(isinstance(p, Mapping) for p in payload):
            keys = list(dict.fromkeys(k for p in payload for k in p))
            write_csv(payload, keys)
        elif isinstance(payload, Mapping):
            self.record(payload)
        else:
            self.out.print(payload)

    def record(self, values: Mapping[str, Any], title: str | None = None) -> None:
        if self.json:
            sys.stdout.write(to_json(values) + "\n")
            return
        if self.csv:
            write_csv([{"key": k, "value": v} for k, v in values.items()], ["key", "value"])
            return
        table = Table(show_header=False, box=None, title=title, title_justify="left", pad_edge=False)
        table.add_column(style="bold cyan", no_wrap=True)
        table.add_column(overflow="fold")
        for key, value in values.items():
            table.add_row(Text(key), _cell(value))
        self.out.print(table)

    def table(
        self,
        rows: Sequence[Mapping[str, Any]],
        columns: Iterable[tuple[str, str]],
        *,
        title: str | None = None,
        empty: str | None = None,
    ) -> None:
        if self.json:
            sys.stdout.write(to_json(list(rows)) + "\n")
            return
        if self.csv:  # the column keys, not their translated labels: a header scripts can rely on
            write_csv(rows, [key for key, _label in columns])
            return
        if not rows:
            self.info(empty or _("Nothing to show."))
            return
        table = Table(title=title, title_justify="left", header_style="bold", pad_edge=False)
        cols = list(columns)
        for _key, label in cols:
            table.add_column(label, overflow="fold")
        for row in rows:
            table.add_row(*(_cell(row.get(key)) for key, _label in cols))
        self.out.print(table)

    # -- messages (stderr) -------------------------------------------------------------------

    # Messages are printed as text, never as markup: they can quote untrusted values.

    def info(self, message: str) -> None:
        if not self.quiet:
            self.err.print(escape(message))

    def success(self, message: str) -> None:
        if not self.quiet:
            self.err.print(f"[green]✔[/green] {escape(message)}")

    def detail(self, message: str) -> None:
        if self.verbose and not self.quiet:
            self.err.print(f"[dim]{escape(message)}[/dim]")

    def warning(self, message: str) -> None:
        self.err.print(f"[yellow]{escape(_('warning:'))}[/yellow] {escape(message)}")

    def error(self, message: str, hint: str | None = None) -> None:
        if self.json:
            sys.stderr.write(to_json({"error": message, "hint": hint}) + "\n")
            return
        self.err.print(f"[red]{escape(_('error:'))}[/red] {escape(message)}")
        if hint:
            self.err.print(f"[dim]{escape(_('hint:'))}[/dim] {escape(hint)}")


def _cell(value: object) -> Text:
    """Table cell as plain text: values are never interpreted as Rich markup."""
    if isinstance(value, Text):
        return value
    if value is None:
        return Text("—")
    if isinstance(value, bool):
        return Text(_("yes") if value else _("no"))
    if isinstance(value, datetime):
        return Text(value.strftime("%Y-%m-%d %H:%M:%S %Z").strip())
    if isinstance(value, list | tuple | set):
        return Text(", ".join(str(v) for v in value) or "—")
    return Text(str(value))
