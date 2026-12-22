"""`veltrix audit`: read the local audit trail (append-only)."""

from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors
from veltrix_cli.services import audit as audit_service

app = typer.Typer(help="Read the audit trail.", no_args_is_help=True)


@app.command("list")
@handle_errors
def list_cmd(
    ctx: typer.Context,
    limit: Annotated[
        int, typer.Option("--limit", "-l", min=1, max=10_000, help="Number of events, newest first.")
    ] = 50,
    action: Annotated[
        str | None, typer.Option("--action", "-a", help="Only this action, e.g. investigation.create.")
    ] = None,
    ref: Annotated[
        str | None, typer.Option("--ref", "-r", help="Only events about this object, e.g. INV-0001.")
    ] = None,
) -> None:
    """List the recorded events."""
    state = context.get(ctx)
    with state.database.session() as session:
        events = audit_service.list_events(session, limit=limit, action=action, object_ref=ref.upper() if ref else None)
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
            ("occurred_at", "When"),
            ("actor", "Actor"),
            ("action", "Action"),
            ("object_ref", "Object"),
            ("result", "Result"),
            ("details", "Details"),
        ],
        empty="The audit trail is empty.",
    )


def _text(value: object) -> str:
    return "/".join(str(v) for v in value) if isinstance(value, list) else str(value)
