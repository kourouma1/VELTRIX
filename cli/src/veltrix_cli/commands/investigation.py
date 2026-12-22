"""`veltrix investigation`: investigations and their authorized scope."""

from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import ask, handle_errors, interactive
from veltrix_cli.domain.scope import Scope, parse_expiry
from veltrix_cli.domain.targets import parse_target
from veltrix_cli.errors import ValidationError
from veltrix_cli.services import investigations
from veltrix_cli.services.audit import current_actor
from veltrix_cli.services.investigations import Investigation

app = typer.Typer(help="Create and manage investigations within an authorized scope.", no_args_is_help=True)
STATUSES = ("active", "closed", "expired")


def _show(ctx: typer.Context, item: Investigation) -> None:
    output = context.get(ctx).output
    if output.json:
        output.data(item.as_dict())
        return
    data = item.as_dict()
    data["targets"] = [str(t) for t in item.targets]
    output.record(data, title=f"{item.ref} · {item.name}")


@app.command("create")
@handle_errors
def create(
    ctx: typer.Context,
    name: Annotated[str | None, typer.Option("--name", "-n", help="Short name of the investigation.")] = None,
    purpose: Annotated[
        str | None, typer.Option("--purpose", "-p", help="Why it is authorized (mandate, ticket, engagement).")
    ] = None,
    owner: Annotated[
        str | None, typer.Option("--owner", help="Person accountable for the scope. Default: the current user.")
    ] = None,
    targets: Annotated[
        list[str] | None,
        typer.Option(
            "--target", "-t", help="Target in scope, as type:value or a value whose type is detected. Repeatable."
        ),
    ] = None,
    expires: Annotated[
        str, typer.Option("--expires", "-e", help="End of the authorization: 30d, 12h, 2w or a date.")
    ] = "30d",
) -> None:
    """Create an investigation. Only passive collection is authorized in this version."""
    state = context.get(ctx)
    name = ask(name, "Name")
    purpose = ask(purpose, "Purpose (mandate, ticket, engagement)")
    owner = owner or current_actor()
    raw_targets = list(targets or [])
    if not raw_targets and interactive():
        state.output.info("Targets in scope, one per line (domain:example.org, 203.0.113.0/24…). Empty line to finish.")
        while entry := typer.prompt("Target", default="", show_default=False).strip():
            raw_targets.append(entry)
    if not raw_targets:
        raise ValidationError("the scope needs at least one target", hint="Add --target domain:example.org.")
    scope = Scope(
        owner=owner,
        purpose=purpose,
        expires_at=parse_expiry(expires),
        targets=tuple(parse_target(t) for t in raw_targets),
    )
    with state.database.session() as session:
        item = investigations.create(session, name=name, scope=scope)
    state.output.success(f"{item.ref} created (passive, until {item.expires_at:%Y-%m-%d %H:%M} UTC)")
    _show(ctx, item)


@app.command("list")
@handle_errors
def list_cmd(
    ctx: typer.Context,
    status: Annotated[str | None, typer.Option("--status", "-s", help=f"Only {', '.join(STATUSES)}.")] = None,
) -> None:
    """List the investigations."""
    state = context.get(ctx)
    if status is not None and status not in STATUSES:
        raise ValidationError(f"unknown status '{status}'", hint=f"Use one of: {', '.join(STATUSES)}.")
    with state.database.session() as session:
        items = investigations.list_all(session, status=status)
    rows = (
        [i.as_dict() | {"targets": len(i.targets)} for i in items]
        if not state.output.json
        else [i.as_dict() for i in items]
    )
    state.output.table(
        rows,
        [
            ("ref", "Ref"),
            ("name", "Name"),
            ("status", "Status"),
            ("owner", "Owner"),
            ("targets", "Targets"),
            ("expires_at", "Expires"),
        ],
        empty="No investigation yet. Create one with `veltrix investigation create`.",
    )


@app.command("show")
@handle_errors
def show(ctx: typer.Context, ref: str = typer.Argument(..., help="INV-0001 or 1.")) -> None:
    """Show one investigation and its scope."""
    with context.get(ctx).database.session() as session:
        item = investigations.show(session, ref)
    _show(ctx, item)


@app.command("close")
@handle_errors
def close(ctx: typer.Context, ref: str = typer.Argument(..., help="INV-0001 or 1.")) -> None:
    """Close an investigation: its scope no longer authorizes anything."""
    state = context.get(ctx)
    with state.database.session() as session:
        item = investigations.close(session, ref)
    state.output.success(f"{item.ref} closed")
    if state.output.json:
        state.output.data(item.as_dict())


@app.command("delete")
@handle_errors
def delete(
    ctx: typer.Context,
    ref: str = typer.Argument(..., help="INV-0001 or 1."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Confirm without a prompt (required in scripts)."),
) -> None:
    """Delete an investigation and its scope. The audit trail keeps a record of the deletion."""
    state = context.get(ctx)
    if not yes:
        if not interactive():
            raise ValidationError("deletion needs confirmation", hint="Add --yes.")
        if not typer.confirm(f"Delete {ref} and its scope? This cannot be undone", default=False):
            state.output.info("Nothing deleted.")
            raise typer.Exit(1)
    with state.database.session() as session:
        deleted = investigations.delete(session, ref)
    state.output.success(f"{deleted} deleted")
    if state.output.json:
        state.output.data({"deleted": deleted})
