"""`veltrix file`: images and documents the analyst adds to an investigation, analysed offline."""

from pathlib import Path
from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors, human_size, require_ref
from veltrix_cli.commands.observations import RefArg
from veltrix_cli.i18n import _
from veltrix_cli.paths import evidence_dir
from veltrix_cli.services import files as service

app = typer.Typer(
    help=_(
        "Images and documents added to an investigation. They are kept as evidence and analysed offline "
        "by `veltrix collect`, in an isolated process."
    ),
    no_args_is_help=True,
)


@app.command("add", help=_("Add an image or a document (type read from its content, 50 MB at most)."))
@handle_errors
def add(
    ctx: typer.Context,
    path: Annotated[Path, typer.Argument(help=_("The file to add."))],
    ref: Annotated[
        str | None,
        typer.Option(
            "--investigation",
            "-i",
            help=_("INV-0001 or 1. Default: the investigation selected with `use` (VELTRIX_INVESTIGATION)."),
            envvar="VELTRIX_INVESTIGATION",
            show_envvar=False,
        ),
    ] = None,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        stored = service.add(session, evidence_dir(), require_ref(ref), path.expanduser())
    if state.output.json:
        state.output.data(stored.as_dict())
        return
    state.output.success(
        _("{evidence} added: {name} ({media_type}, {size}), SHA-256 {sha}").format(
            evidence=stored.ref,
            name=stored.name,
            media_type=stored.format,
            size=human_size(stored.size),
            sha=stored.sha256[:16] + "…",
        )
    )
    state.output.detail(_("Analyse it with `veltrix collect` (or --target file:{sha}).").format(sha=stored.sha256[:12]))


@app.command("list", help=_("List the files added to an investigation."))
@handle_errors
def list_cmd(ctx: typer.Context, ref: RefArg = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        items = service.list_files(session, require_ref(ref))
    if state.output.json:
        state.output.data([i.as_dict() for i in items])
        return
    state.output.table(
        [i.as_dict() | {"size": human_size(i.size), "sha256": i.sha256[:16] + "…"} for i in items],
        [
            ("ref", _("Ref")),
            ("name", _("Name")),
            ("format", _("Type")),
            ("size", _("Size")),
            ("sha256", "SHA-256"),
            ("added_at", _("Added")),
        ],
        empty=_("No file yet. Add one with `veltrix file add <path>`."),
    )
