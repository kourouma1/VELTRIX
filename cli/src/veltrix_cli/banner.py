"""Start-up banner, in the spirit of msfconsole: a random ASCII-art logo and real figures.

Printed only for people (a terminal), never in JSON, quiet or piped output. The figures are
read from the installation; when something is unknown, the banner says so.
"""

import secrets
from dataclasses import dataclass
from pathlib import Path

import pyfiglet
from rich.console import Console
from rich.text import Text

from veltrix_cli import __version__
from veltrix_cli.i18n import _
from veltrix_cli.modules import MODULES

FONTS = (
    "ansi_shadow",
    "bloody",
    "3d-ascii",
    "delta_corps_priest_1",
    "sub-zero",
    "poison",
    "graffiti",
    "larry3d",
    "starwars",
    "slant",
    "doom",
    "epic",
    "colossal",
    "banner3",
)
GRADIENT = ("#fff4c2", "#ffe680", "#ffd84d", "#f5c518", "#e0a800", "#c28a00", "#9c6f00")
TIPS = (
    "Select an investigation with `use INV-0001`, then run `collect` without repeating its reference.",
    "Add --json before any command to get machine-readable output: `--json observations list`.",
    "A wildcard target such as *.example.org authorizes its subdomains; collect them one by one.",
    "`veltrix plugins check` tells you which sources are reachable before you collect.",
    "Secrets are never passed as arguments: `config secret set NAME` asks for them without echo.",
    "Every collection is written to the audit trail: `audit list --action collection.run`.",
    "An observation is a fact seen in a source, at a time. Check `last seen` and `valid until`.",
    "Close an investigation when the mission ends: its scope then authorizes nothing.",
    "`veltrix --lang en` or `--lang fr` switches the language of the help and messages.",
)


@dataclass(frozen=True)
class BannerStats:
    plugins: int | None
    modules_available: int | None
    active_investigations: int | None


def gather_stats(database_url: str | None, disabled: list[str]) -> BannerStats:
    """Real figures, or None when they cannot be read without side effects."""
    from veltrix_cli.plugins.registry import discover  # noqa: PLC0415

    try:
        plugins, _failures = discover(disabled)
        enabled = [p for p in plugins if p.enabled]
        plugin_count: int | None = len(enabled)
        available: int | None = len({p.module for p in enabled} | {m.name for m in MODULES if m.command})
    except Exception:  # the banner never fails the start-up
        plugin_count = available = None
    return BannerStats(plugin_count, available, _active_investigations(database_url))


def _active_investigations(database_url: str | None) -> int | None:
    from veltrix_cli.storage.database import Database, default_url  # noqa: PLC0415

    url = database_url or default_url()
    if url.startswith("sqlite:///") and not Path(url.removeprefix("sqlite:///")).is_file():
        return 0  # no database yet: nothing created, nothing to count
    try:
        from veltrix_cli.services.investigations import list_all  # noqa: PLC0415

        database = Database(url)
        try:
            if database.current_revision() != database.head_revision():
                return None
            with database.session() as session:
                return len(list_all(session, status="active"))
        finally:
            database.close()
    except Exception:
        return None


def _logo(width: int, font: str | None) -> Text:
    choices = [font] if font else list(FONTS)
    fitting = []
    for name in choices:
        art = pyfiglet.figlet_format("VELTRIX", font=name, width=400).rstrip("\n")
        lines = [line for line in art.splitlines()]
        while lines and not lines[0].strip():
            lines.pop(0)
        if lines and max(len(line) for line in lines) <= width:
            fitting.append(lines)
    if not fitting:
        return Text("VELTRIX OSINT", style="bold #f5c518")
    lines = secrets.choice(fitting)
    logo = Text()
    for index, line in enumerate(lines):
        logo.append(line + "\n", style=GRADIENT[min(index * len(GRADIENT) // max(len(lines), 1), len(GRADIENT) - 1)])
    return logo


def _figure(value: int | None) -> str:
    return "?" if value is None else str(value)


def render(console: Console, stats: BannerStats, *, font: str | None = None) -> None:
    console.print(_logo(console.width, font), end="")
    gold, dim = "#f5c518", "#8a8a8a"
    lines = [
        f"veltrix v{__version__} · VELTRIX OSINT",
        _("{plugins} plugins · {available}/{total} modules available").format(
            plugins=_figure(stats.plugins), available=_figure(stats.modules_available), total=len(MODULES)
        ),
        _("{count} active investigation(s) · passive mode").format(count=_figure(stats.active_investigations)),
        _("Authorized use only: every collection needs a scope"),
    ]
    inner = max(len(line) for line in lines) + 2
    console.print()
    for index, line in enumerate(lines):
        prefix = "       =[ " if index == 0 else "+ -- --=[ "
        row = Text(prefix, style=dim)
        row.append(line.ljust(inner), style=f"bold {gold}" if index == 0 else "white")
        row.append("]", style=dim)
        console.print(row)
    console.print()
    tip = Text(_("VELTRIX tip: "), style=f"bold {gold}")
    tip.append(_(secrets.choice(TIPS)))
    console.print(tip)
    console.print()
