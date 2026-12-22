import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.services.doctor import CheckStatus, run_checks

ICON = {
    CheckStatus.OK: "[green]✔ ok[/green]",
    CheckStatus.WARN: "[yellow]! warn[/yellow]",
    CheckStatus.FAIL: "[red]✘ fail[/red]",
}


@handle_errors
def doctor(
    ctx: typer.Context,
    network: bool = typer.Option(False, "--network", help="Also check DNS resolution (contacts your resolver)."),
) -> None:
    """Check the installation: Python, configuration, data directory, database, plugins."""
    state = context.get(ctx)
    checks = run_checks(state.store, state.profile, network=network)
    if state.output.json:
        state.output.data(
            {"ok": all(c.status is not CheckStatus.FAIL for c in checks), "checks": [c.as_dict() for c in checks]}
        )
    else:
        state.output.table(
            [{"check": c.name, "status": ICON[c.status], "detail": c.detail} for c in checks],
            [("check", "Check"), ("status", "Status"), ("detail", "Detail")],
        )
    if any(c.status is CheckStatus.FAIL for c in checks):
        raise typer.Exit(int(ExitCode.CHECK_FAILED))
