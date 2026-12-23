"""`veltrix observations` and `veltrix runs`: what collection stored."""

from enum import StrEnum
from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import (
    MinConfidenceOpt,
    SinceOpt,
    empty_message,
    handle_errors,
    require_ref,
    since,
)
from veltrix_cli.i18n import _
from veltrix_cli.services import observations as service

app = typer.Typer(help=_("Read the observed facts stored for an investigation."), no_args_is_help=True)
runs_app = typer.Typer(help=_("Read the history of collection runs."), no_args_is_help=True)
REF_HELP = _("INV-0001 or 1. Default: the investigation selected with `use` (VELTRIX_INVESTIGATION).")


class RunStatus(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"


RefArg = Annotated[str | None, typer.Argument(help=REF_HELP, envvar="VELTRIX_INVESTIGATION", show_envvar=False)]


def _confidence(value: float | None) -> str:
    if value is None:
        return "—"
    return _("high") if value >= 0.8 else _("medium") if value >= 0.5 else _("low")


@app.command("list", help=_("List the observations (observed facts, with their source)."))
@handle_errors
def list_cmd(
    ctx: typer.Context,
    ref: RefArg = None,
    target: Annotated[str | None, typer.Option("--target", "-t", help=_("Only this entity, e.g. example.org."))] = None,
    kind: Annotated[
        str | None, typer.Option("--type", help=_("Only types starting with this, e.g. dns. or email."))
    ] = None,
    limit: Annotated[int, typer.Option("--limit", "-l", min=1, max=10_000, help=_("Maximum number of rows."))] = 500,
    plugin: Annotated[str | None, typer.Option("--plugin", "-p", help=_("Only facts found by this plugin."))] = None,
    source: Annotated[str | None, typer.Option("--source", help=_("Only facts from this source, e.g. rdap."))] = None,
    min_confidence: MinConfidenceOpt = None,
    since_text: SinceOpt = None,
    search: Annotated[str | None, typer.Option("--search", "-q", help=_("Only values containing this text."))] = None,
    sort: Annotated[
        service.Sort,
        typer.Option(
            "--sort", help=_("Order: by entity, type, confidence (highest first) or recent (last seen first).")
        ),
    ] = service.Sort.ENTITY,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        items = service.list_observations(
            session,
            require_ref(ref),
            entity=target,
            type_prefix=kind,
            limit=limit,
            plugin=plugin,
            source=source,
            min_confidence=min_confidence,
            since=since(since_text),
            search=search,
            sort=sort,
        )
    if state.output.json:
        state.output.data([i.as_dict() for i in items])
        return
    state.output.table(
        [i.as_dict() | {"confidence": _confidence(i.confidence), "method": _(i.method)} for i in items],
        [
            ("entity", _("Entity")),
            ("type", _("Type")),
            ("value", _("Value")),
            ("source", _("Source")),
            ("method", _("Method")),
            ("confidence", _("Confidence")),
            ("last_seen_at", _("Last seen")),
        ],
        empty=empty_message(
            _("No observation yet. Run `veltrix collect` first."),
            target,
            kind,
            plugin,
            source,
            min_confidence,
            since_text,
            search,
        ),
    )


@runs_app.command("list", help=_("List the collection runs, newest first."))
@handle_errors
def runs_list(
    ctx: typer.Context,
    ref: RefArg = None,
    limit: Annotated[int, typer.Option("--limit", "-l", min=1, max=10_000, help=_("Maximum number of rows."))] = 100,
    status: Annotated[
        RunStatus | None, typer.Option("--status", "-s", help=_("Only successful or only failed runs."))
    ] = None,
    plugin: Annotated[str | None, typer.Option("--plugin", "-p", help=_("Only the runs of this plugin."))] = None,
    since_text: SinceOpt = None,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        runs = service.list_runs(
            session,
            require_ref(ref),
            limit=limit,
            status=status.value if status else None,
            plugin=plugin,
            since=since(since_text),
        )
    if state.output.json:
        state.output.data([r.as_dict() for r in runs])
        return
    state.output.table(
        [r.as_dict() | {"status": _(r.status), "error": r.error or ""} for r in runs],
        [
            ("started_at", _("Started")),
            ("plugin", _("Plugin")),
            ("target", _("Target")),
            ("status", _("Status")),
            ("observations", _("Observations")),
            ("error", _("Error")),
        ],
        empty=empty_message(_("No collection run yet."), status, plugin, since_text),
    )
