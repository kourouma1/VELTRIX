"""`veltrix audit`: read the local audit trail (append-only)."""

from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import SinceOpt, handle_errors, since
from veltrix_cli.i18n import _
from veltrix_cli.services import audit as audit_service

app = typer.Typer(help=_("Read the audit trail."), no_args_is_help=True)


def _text(value: object) -> str:
    return "/".join(str(v) for v in value) if isinstance(value, list) else str(value)


@app.command("list", help=_("List the recorded events."))
@handle_errors
def list_cmd(
    ctx: typer.Context,
    limit: Annotated[
        int, typer.Option("--limit", "-l", min=1, max=10_000, help=_("Number of events, newest first."))
    ] = 50,
    action: Annotated[
        str | None,
        typer.Option(
            "--action",
            "-a",
            help=_("Only this action, e.g. investigation.create, or a family ending in a dot: collection."),
        ),
    ] = None,
    ref: Annotated[
        str | None, typer.Option("--ref", "-r", help=_("Only events about this object, e.g. INV-0001."))
    ] = None,
    since_text: SinceOpt = None,
    result: Annotated[
        str | None, typer.Option("--result", help=_("Only this result: success, partial, failure or refused."))
    ] = None,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        events = audit_service.list_events(
            session,
            limit=limit,
            action=action,
            object_ref=ref.upper() if ref else None,
            since=since(since_text),
            result=result,
        )
    rows: list[dict[str, object]] = [
        {
            "occurred_at": e.occurred_at,
            "actor": e.actor,
            "action": e.action,
            "object_ref": e.object_ref,
            "result": e.result,
            "details": e.details if state.output.json else ", ".join(f"{k}={_text(v)}" for k, v in e.details.items()),
        }
        for e in events
    ]
    state.output.table(
        rows,
        [
            ("occurred_at", _("When")),
            ("actor", _("Actor")),
            ("action", _("Action")),
            ("object_ref", _("Object")),
            ("result", _("Result")),
            ("details", _("Details")),
        ],
        empty=_("The audit trail is empty."),
    )
