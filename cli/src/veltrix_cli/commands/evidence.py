"""`veltrix evidence`: the raw source responses kept during collection, and their integrity."""

from pathlib import Path
from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors, require_ref
from veltrix_cli.commands.observations import RefArg
from veltrix_cli.exit_codes import ExitCode
from veltrix_cli.i18n import _
from veltrix_cli.paths import evidence_dir
from veltrix_cli.services import evidence as service

app = typer.Typer(
    help=_("Raw responses received from sources during collection, with their SHA-256 hash."), no_args_is_help=True
)
EvidenceArg = Annotated[str, typer.Argument(help=_("EV-000001 or 1."))]


def _size(value: int) -> str:
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value / 1024 / 1024:.1f} MB"


@app.command("list", help=_("List the evidence of an investigation."))
@handle_errors
def list_cmd(
    ctx: typer.Context,
    ref: RefArg = None,
    plugin: Annotated[str | None, typer.Option("--plugin", "-p", help=_("Only the evidence of this plugin."))] = None,
    limit: Annotated[int, typer.Option("--limit", "-l", min=1, max=100_000, help=_("Maximum number of rows."))] = 1000,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        items = service.list_evidence(session, require_ref(ref), plugin=plugin, limit=limit)
    if state.output.json:
        state.output.data([i.as_dict() for i in items])
        return
    state.output.table(
        [
            i.as_dict()
            | {"size": _size(i.size), "sha256": i.sha256[:16] + "…", "redacted": _("yes") if i.redacted else ""}
            for i in items
        ],
        [
            ("ref", _("Ref")),
            ("plugin", _("Plugin")),
            ("kind", _("Kind")),
            ("locator", _("Source")),
            ("status", _("Status")),
            ("size", _("Size")),
            ("sha256", "SHA-256"),
            ("redacted", _("Redacted")),
        ],
        empty=_("No evidence yet. It is kept during `veltrix collect`."),
    )


@app.command("show", help=_("Show one piece of evidence (metadata only; use `export` for the content)."))
@handle_errors
def show(ctx: typer.Context, ref: EvidenceArg) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        state.output.record(service.show(session, ref))


@app.command("export", help=_("Write the stored content of a piece of evidence to a file, after checking its hash."))
@handle_errors
def export(
    ctx: typer.Context,
    ref: EvidenceArg,
    file: Annotated[Path, typer.Option("--file", "-f", help=_("Destination file (owner-only permissions)."))],
    force: Annotated[bool, typer.Option("--force", help=_("Replace the file if it exists."))] = False,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        exported, written = service.export(session, evidence_dir(), ref, file, force=force)
    state.output.success(_("{ref} written to {path}").format(ref=exported, path=written))


@app.command("verify", help=_("Recompute the hash of every stored response of an investigation."))
@handle_errors
def verify(ctx: typer.Context, ref: RefArg = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        results = service.verify(session, evidence_dir(), require_ref(ref))
    failed = [r for r in results if r.status != "ok"]
    if state.output.json:
        state.output.data({"checked": len(results), "failed": len(failed), "results": [r.as_dict() for r in results]})
    else:
        state.output.table(
            [r.as_dict() | {"status": _(r.status)} for r in failed],
            [("ref", _("Ref")), ("status", _("Status")), ("sha256", "SHA-256")],
            empty=_("{count} piece(s) of evidence checked: all intact.").format(count=len(results)),
        )
    if failed:
        raise typer.Exit(int(ExitCode.CHECK_FAILED))
