import typer
from rich.text import Text

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.i18n import _
from veltrix_cli.services.doctor import CheckStatus, run_checks

STYLE = {CheckStatus.OK: ("✔ ok", "green"), CheckStatus.WARN: ("! warn", "yellow"), CheckStatus.FAIL: ("✘ fail", "red")}
HELP = _("Check the installation: Python, configuration, data directory, database, plugins.")


@handle_errors
def doctor(
    ctx: typer.Context,
    network: bool = typer.Option(False, "--network", help=_("Also check DNS resolution (contacts your resolver).")),
) -> None:
    state = context.get(ctx)
    checks = run_checks(state.store, state.profile, network=network)
    failed = any(c.status is CheckStatus.FAIL for c in checks)
    if state.output.json:
        state.output.data({"ok": not failed, "checks": [c.as_dict() for c in checks]})
    else:
        state.output.table(
            [{"check": c.name, "status": Text(*STYLE[c.status]), "detail": c.detail} for c in checks],
            [("check", _("Check")), ("status", _("Status")), ("detail", _("Detail"))],
        )
    if failed:
        raise typer.Exit(int(ExitCode.CHECK_FAILED))
