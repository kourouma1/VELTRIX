"""Entry point of the `veltrix` command."""

from pathlib import Path
from typing import Annotated

import typer

from veltrix_cli.commands import audit, config, db, investigation, modules, plugins
from veltrix_cli.commands.doctor import doctor
from veltrix_cli.commands.version import version
from veltrix_cli.config.model import ColorMode, LogLevel, OutputFormat
from veltrix_cli.config.store import ConfigStore
from veltrix_cli.context import AppContext
from veltrix_cli.errors import ConfigError
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.logs import configure_logging
from veltrix_cli.output import Output

app = typer.Typer(
    name="veltrix",
    help="VELTRIX OSINT — passive open-source intelligence, from the command line. Authorized scope only.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)
app.command("version")(version)
app.command("doctor")(doctor)
app.add_typer(config.app, name="config")
app.add_typer(plugins.app, name="plugins")
app.add_typer(modules.app, name="modules")
app.add_typer(investigation.app, name="investigation")
app.add_typer(audit.app, name="audit")
app.add_typer(db.app, name="db")


@app.callback()
def root(
    ctx: typer.Context,
    json_output: Annotated[bool, typer.Option("--json", help="Print JSON on stdout (same as --output json).")] = False,
    output: Annotated[
        str | None, typer.Option("--output", "-o", help="table or json. Default: from the profile.")
    ] = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Only data and errors.")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="More details on stderr.")] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Debug logs and full tracebacks.")] = False,
    config_file: Annotated[
        Path | None, typer.Option("--config", "-c", help="Configuration file to use.", dir_okay=False)
    ] = None,
    profile: Annotated[str | None, typer.Option("--profile", "-P", help="Profile to use for this run.")] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help="No colours.")] = False,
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
            raise typer.BadParameter("must be table or json", param_hint="--output")
        fmt = "json" if output == "json" else "table"
    if json_output:
        fmt = "json"
    configure_logging(level, debug=debug)
    ctx.obj = AppContext(
        store=store,
        profile=profile,
        output=Output(format=fmt, quiet=quiet, verbose=verbose or debug, color=color),
        debug=debug,
    )


def main() -> None:
    try:
        app()
    except KeyboardInterrupt:
        raise SystemExit(int(ExitCode.INTERRUPTED)) from None
