"""`veltrix report`: an investigation report built from the stored data."""

import sys
from pathlib import Path
from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors, require_ref
from veltrix_cli.commands.observations import RefArg
from veltrix_cli.i18n import _
from veltrix_cli.paths import tsa_roots_dir
from veltrix_cli.services import report as service
from veltrix_cli.services.report import ReportFormat
from veltrix_cli.services.stix import Tlp

HELP = _(
    "Generate an investigation report (JSON, Markdown, HTML or a STIX 2.1 bundle) from the stored data only: "
    "scope, runs, observed facts, entities, and relations, with inferred ones kept apart."
)


@handle_errors
def report(
    ctx: typer.Context,
    ref: RefArg = None,
    fmt: Annotated[ReportFormat, typer.Option("--format", "-F", help=_("Report format."))] = ReportFormat.HTML,
    file: Annotated[
        Path | None,
        typer.Option("--file", "-f", help=_("Write to this file (owner-only permissions). Default: standard output.")),
    ] = None,
    force: Annotated[bool, typer.Option("--force", help=_("Replace the file if it exists."))] = False,
    tlp: Annotated[
        Tlp,
        typer.Option("--tlp", help=_("TLP marking of a STIX bundle: who may receive it. Ignored by other formats.")),
    ] = Tlp.AMBER,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        result = service.generate(session, require_ref(ref), fmt, tsa_roots_dir(), tlp)
    if file is None:
        sys.stdout.write(result.text)
        return
    written = service.write(result.text, file, force=force)
    summary = result.data["summary"]
    state.output.success(
        _("Report written to {path} ({observations} observations, {entities} entities).").format(
            path=written, observations=summary["observations"], entities=summary["entities"]
        )
    )
