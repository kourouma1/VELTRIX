"""`veltrix note` and `veltrix hypothesis`: the analyst's own words, kept apart from the facts."""

from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import SearchOpt, handle_errors, require_ref
from veltrix_cli.commands.observations import RefArg
from veltrix_cli.i18n import _
from veltrix_cli.services import annotations as service
from veltrix_cli.services.annotations import Annotation, Kind, Status

note_app = typer.Typer(help=_("Notes of the analyst (context, decisions, leads)."), no_args_is_help=True)
hypothesis_app = typer.Typer(
    help=_("Hypotheses of the analyst: possible explanations to test, never facts."), no_args_is_help=True
)
TextOpt = Annotated[str, typer.Option("--message", "-m", help=_("The text."))]
AboutOpt = Annotated[str | None, typer.Option("--about", "-a", help=_("Entity it is about, e.g. domain:example.org."))]
AboutFilter = Annotated[
    str | None, typer.Option("--about", "-a", help=_("Only those about this entity, e.g. example.org."))
]


def _show(ctx: typer.Context, items: list[Annotation], empty: str) -> None:
    output = context.get(ctx).output
    if output.json:
        output.data([i.as_dict() for i in items])
        return
    output.table(
        [i.as_dict() | {"status": _(i.status) if i.status else "", "about": i.about or ""} for i in items],
        [
            ("ref", _("Ref")),
            ("status", _("Status")),
            ("about", _("About")),
            ("text", _("Text")),
            ("author", _("Author")),
            ("updated_at", _("Updated")),
        ],
        empty=empty,
    )


def _added(ctx: typer.Context, item: Annotation) -> None:
    output = context.get(ctx).output
    if output.json:
        output.data(item.as_dict())
    else:
        output.success(_("{ref} added to {investigation}").format(ref=item.ref, investigation=item.investigation))


@note_app.command("add", help=_("Add a note to an investigation."))
@handle_errors
def note_add(ctx: typer.Context, message: TextOpt, ref: RefArg = None, about: AboutOpt = None) -> None:
    with context.get(ctx).database.session() as session:
        item = service.add(session, require_ref(ref), Kind.NOTE, message, about=about)
    _added(ctx, item)


@note_app.command("list", help=_("List the notes of an investigation."))
@handle_errors
def note_list(ctx: typer.Context, ref: RefArg = None, about: AboutFilter = None, search: SearchOpt = None) -> None:
    with context.get(ctx).database.session() as session:
        items = service.list_all(session, require_ref(ref), Kind.NOTE, about=about, search=search)
    _show(ctx, items, _("No note yet."))


@note_app.command("remove", help=_("Remove a note."))
@handle_errors
def note_remove(ctx: typer.Context, ref: Annotated[str, typer.Argument(help=_("N-0001."))]) -> None:
    with context.get(ctx).database.session() as session:
        removed = service.remove(session, ref, Kind.NOTE)
    context.get(ctx).output.success(_("{ref} removed").format(ref=removed))


@hypothesis_app.command("add", help=_("Add a hypothesis (status: open)."))
@handle_errors
def hypothesis_add(ctx: typer.Context, message: TextOpt, ref: RefArg = None, about: AboutOpt = None) -> None:
    with context.get(ctx).database.session() as session:
        item = service.add(session, require_ref(ref), Kind.HYPOTHESIS, message, about=about)
    _added(ctx, item)


@hypothesis_app.command("list", help=_("List the hypotheses of an investigation."))
@handle_errors
def hypothesis_list(
    ctx: typer.Context,
    ref: RefArg = None,
    status: Annotated[Status | None, typer.Option("--status", "-s", help=_("Only this status."))] = None,
    about: AboutFilter = None,
    search: SearchOpt = None,
) -> None:
    with context.get(ctx).database.session() as session:
        items = service.list_all(session, require_ref(ref), Kind.HYPOTHESIS, status=status, about=about, search=search)
    _show(ctx, items, _("No hypothesis yet."))


@hypothesis_app.command(
    "set", help=_("Change the status of a hypothesis. Supported or refuted needs a reason; it stays a hypothesis.")
)
@handle_errors
def hypothesis_set(
    ctx: typer.Context,
    ref: Annotated[str, typer.Argument(help=_("H-0001."))],
    status: Annotated[Status, typer.Option("--status", "-s", help=_("open, supported or refuted."))],
    reason: Annotated[str | None, typer.Option("--reason", "-r", help=_("Why, citing the evidence."))] = None,
) -> None:
    with context.get(ctx).database.session() as session:
        item = service.set_status(session, ref, status, reason)
    output = context.get(ctx).output
    if output.json:
        output.data(item.as_dict())
    else:
        output.success(_("{ref} is now {status}").format(ref=item.ref, status=_(item.status or "")))


@hypothesis_app.command("remove", help=_("Remove a hypothesis."))
@handle_errors
def hypothesis_remove(ctx: typer.Context, ref: Annotated[str, typer.Argument(help=_("H-0001."))]) -> None:
    with context.get(ctx).database.session() as session:
        removed = service.remove(session, ref, Kind.HYPOTHESIS)
    context.get(ctx).output.success(_("{ref} removed").format(ref=removed))
