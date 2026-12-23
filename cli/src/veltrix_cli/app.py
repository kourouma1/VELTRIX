"""The `veltrix` Typer application, its global options and the console."""

import os
import sys
from pathlib import Path
from typing import Annotated

import typer

from veltrix_cli.commands import (
    annotations,
    audit,
    config,
    db,
    evidence,
    files,
    graph,
    investigation,
    modules,
    observations,
    plugins,
    presets,
)
from veltrix_cli.commands.collect import HELP as COLLECT_HELP
from veltrix_cli.commands.collect import collect
from veltrix_cli.commands.doctor import HELP as DOCTOR_HELP
from veltrix_cli.commands.doctor import doctor
from veltrix_cli.commands.report import HELP as REPORT_HELP
from veltrix_cli.commands.report import report
from veltrix_cli.commands.version import HELP as VERSION_HELP
from veltrix_cli.commands.version import version
from veltrix_cli.config.model import ColorMode, LogLevel, OutputFormat
from veltrix_cli.config.store import ConfigStore
from veltrix_cli.context import AppContext
from veltrix_cli.context import close as close_context
from veltrix_cli.errors import ConfigError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.i18n import _, apply_to_typer
from veltrix_cli.logs import configure_logging
from veltrix_cli.output import Output

apply_to_typer()

app = typer.Typer(
    name="veltrix",
    help=_("VELTRIX OSINT — passive open-source intelligence, from the command line. Authorized scope only."),
    epilog=_("Run `veltrix` alone in a terminal to open the interactive console."),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)
app.command("version", help=VERSION_HELP)(version)
app.command("doctor", help=DOCTOR_HELP)(doctor)
app.command("collect", help=COLLECT_HELP)(collect)
app.command("report", help=REPORT_HELP)(report)
app.add_typer(investigation.app, name="investigation")
app.add_typer(observations.app, name="observations")
app.add_typer(observations.runs_app, name="runs")
app.add_typer(graph.entities_app, name="entities")
app.add_typer(graph.relations_app, name="relations")
app.add_typer(evidence.app, name="evidence")
app.add_typer(files.app, name="file")
app.add_typer(annotations.note_app, name="note")
app.add_typer(annotations.hypothesis_app, name="hypothesis")
app.add_typer(modules.app, name="modules")
app.add_typer(plugins.app, name="plugins")
app.add_typer(presets.app, name="presets")
app.add_typer(audit.app, name="audit")
app.add_typer(config.app, name="config")
app.add_typer(db.app, name="db")


@app.command("banner", help=_("Show the start-up banner."))
def banner_cmd(ctx: typer.Context) -> None:
    state: AppContext = ctx.find_root().obj
    _show_banner(state)


@app.command("console", help=_("Open the interactive console (also: `veltrix` alone in a terminal)."))
def console_cmd(ctx: typer.Context) -> None:
    state: AppContext = ctx.find_root().obj
    if not _interactive():
        state.output.error(_("the console needs a terminal"))
        raise typer.Exit(int(ExitCode.USAGE))
    start_console(state.store, state.profile)


@app.callback()
def root(
    ctx: typer.Context,
    json_output: Annotated[
        bool, typer.Option("--json", help=_("Print JSON on stdout (same as --output json)."))
    ] = False,
    output: Annotated[
        str | None, typer.Option("--output", "-o", help=_("table or json. Default: from the profile."))
    ] = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help=_("Only data and errors."))] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help=_("More details on stderr."))] = False,
    debug: Annotated[bool, typer.Option("--debug", help=_("Debug logs and full tracebacks."))] = False,
    config_file: Annotated[
        Path | None, typer.Option("--config", "-c", help=_("Configuration file to use."), dir_okay=False)
    ] = None,
    profile: Annotated[str | None, typer.Option("--profile", "-P", help=_("Profile to use for this run."))] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=_("No colours."))] = False,
    lang: Annotated[str | None, typer.Option("--lang", help=_("Language of help and messages: en or fr."))] = None,
) -> None:
    store = ConfigStore(config_file.expanduser() if config_file else None)
    fmt: OutputFormat = "table"
    color: ColorMode = "never" if no_color else "auto"
    level: LogLevel = "warning"
    try:
        settings = store.effective(profile)
        fmt, level = settings.profile.output, settings.profile.log_level
        color = "never" if no_color else settings.profile.color
    except ConfigError:
        pass  # reported by the command that needs the settings; `config init --force` still works
    if output is not None:
        if output not in ("table", "json"):
            raise typer.BadParameter(_("must be table or json"), param_hint="--output")
        fmt = "json" if output == "json" else "table"
    if json_output:
        fmt = "json"
    configure_logging(level, debug=debug)
    state = AppContext(
        store=store,
        profile=profile,
        output=Output(format=fmt, quiet=quiet, verbose=verbose or debug, color=color),
        debug=debug,
    )
    ctx.obj = state
    ctx.call_on_close(lambda: close_context(state))


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _show_banner(state: AppContext) -> None:
    from veltrix_cli.banner import gather_stats, render  # noqa: PLC0415

    if state.output.json or state.output.quiet:
        return
    try:
        settings = state.settings
        url, disabled = settings.profile.database_url, settings.profile.plugins.disabled
    except ConfigError:
        url, disabled = None, []
    render(state.output.err if not sys.stdout.isatty() else state.output.out, gather_stats(url, disabled))


def _run_line(words: list[str]) -> int:
    try:
        app(words, prog_name="veltrix", standalone_mode=True)
    except SystemExit as exc:
        return int(exc.code or 0) if isinstance(exc.code, int) else 1
    return 0


def catalogue() -> list[tuple[str, str, list[str]]]:
    """Every veltrix command with its one-line help and sub-commands, read from the application itself."""
    from typer.core import TyperGroup  # noqa: PLC0415

    group = typer.main.get_command(app)
    if not isinstance(group, TyperGroup):
        return []
    context = typer.Context(group, info_name="veltrix")
    rows = []
    for name in group.list_commands(context):
        command = group.get_command(context, name)
        if command is None or command.hidden or name in {"console", "banner"}:  # banner is a console built-in
            continue
        subcommands: list[str] = []
        if isinstance(command, TyperGroup):
            subcommands = [s for s, sub in command.commands.items() if not sub.hidden]
        rows.append((name, command.get_short_help_str(limit=140), subcommands))
    return rows


def start_console(store: ConfigStore, profile: str | None) -> None:
    from veltrix_cli.console import loop  # noqa: PLC0415
    from veltrix_cli.services import investigations  # noqa: PLC0415
    from veltrix_cli.storage.database import Database  # noqa: PLC0415

    state = AppContext(store=store, profile=profile, output=Output(color="auto"))

    def select(ref: str) -> str:
        database = Database(state.settings.profile.database_url)
        if database.current_revision() != database.head_revision():
            database.upgrade()
        try:
            with database.session() as session:
                return investigations.show(session, ref).ref
        finally:
            database.close()

    loop(_run_line, select, state.output.out, lambda: _show_banner(state), catalogue)


def run(argv: list[str]) -> None:
    """Bare `veltrix` in a terminal opens the console; anything else runs one command."""
    if not argv and _interactive() and not os.environ.get("VELTRIX_NO_CONSOLE"):
        start_console(ConfigStore(), None)
        return
    try:
        app(argv, prog_name="veltrix")
    except KeyboardInterrupt:
        raise SystemExit(int(ExitCode.INTERRUPTED)) from None


def main() -> None:
    """Kept for `python -m veltrix_cli.app`; the installed command goes through the launcher."""
    run(sys.argv[1:])
