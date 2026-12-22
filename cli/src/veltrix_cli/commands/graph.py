"""`veltrix entities` and `veltrix relations`: the graph computed from the observed facts."""

import sys
from enum import StrEnum
from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import handle_errors, require_ref
from veltrix_cli.commands.observations import RefArg
from veltrix_cli.i18n import _
from veltrix_cli.services import correlation
from veltrix_cli.services.investigations import parse_ref

entities_app = typer.Typer(help=_("Entities found in an investigation's observations."), no_args_is_help=True)
relations_app = typer.Typer(
    help=_("Relations between entities: observed (from a fact) or inferred (calculated, to verify)."),
    no_args_is_help=True,
)


class Kind(StrEnum):
    OBSERVED = "observed"
    INFERRED = "inferred"


def _yes_no(value: bool | None) -> str:
    return "—" if value is None else _("yes") if value else _("no")


@entities_app.command("list", help=_("List the entities: the targets and what their observations point to."))
@handle_errors
def entities_list(
    ctx: typer.Context,
    ref: RefArg = None,
    kind: Annotated[str | None, typer.Option("--type", help=_("Only this entity type, e.g. domain or ip."))] = None,
) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        graph = correlation.correlate(session, require_ref(ref))
    items = [e for e in graph.entities if kind is None or e.type == kind.strip().lower()]
    if state.output.json:
        state.output.data([e.as_dict() for e in items])
        return
    state.output.table(
        [e.as_dict() | {"origin": _(e.origin), "in_scope": _yes_no(e.in_scope)} for e in items],
        [
            ("type", _("Type")),
            ("value", _("Value")),
            ("origin", _("Origin")),
            ("in_scope", _("In scope")),
            ("observations", _("Observations")),
        ],
        empty=_("No entity yet. Run `veltrix collect` first."),
    )


@relations_app.command("list", help=_("List the relations, each with its evidence."))
@handle_errors
def relations_list(
    ctx: typer.Context,
    ref: RefArg = None,
    kind: Annotated[Kind | None, typer.Option("--kind", help=_("Only observed or only inferred relations."))] = None,
    dot: Annotated[bool, typer.Option("--dot", help=_("Print a Graphviz DOT graph instead of a table."))] = False,
) -> None:
    state = context.get(ctx)
    reference = require_ref(ref)
    with state.database.session() as session:
        graph = correlation.correlate(session, reference)
    if kind is not None:
        graph.relations = [r for r in graph.relations if r.kind == kind.value]
    if dot:
        sys.stdout.write(correlation.to_dot(graph, f"INV-{parse_ref(reference):04d}"))
        return
    if state.output.json:
        state.output.data([r.as_dict() for r in graph.relations])
        return
    state.output.table(
        [
            r.as_dict() | {"kind": _(r.kind), "confidence": f"{r.confidence:.1f}", "evidence": len(r.evidence)}
            for r in graph.relations
        ],
        [
            ("source", _("From")),
            ("relation", _("Relation")),
            ("target", _("To")),
            ("kind", _("Kind")),
            ("confidence", _("Confidence")),
            ("evidence", _("Evidence")),
        ],
        empty=_("No relation yet. Run `veltrix collect` first."),
    )
    if graph.inferred():
        state.output.info(
            _("Inferred relations are calculated, not observed: verify them before relying on them (see --json).")
        )
    if graph.truncated:
        state.output.warning(_("Too many inferred relations: only the first ones are shown."))
