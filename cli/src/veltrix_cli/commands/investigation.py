"""`veltrix investigation`: investigations and their authorized scope."""

from typing import Annotated

import typer

from veltrix_cli import context
from veltrix_cli.commands._common import ask, handle_errors, interactive, require_ref
from veltrix_cli.domain.scope import Method, Scope, parse_expiry
from veltrix_cli.domain.targets import Target, parse_target
from veltrix_cli.errors import ValidationError
from veltrix_cli.i18n import _
from veltrix_cli.paths import evidence_dir
from veltrix_cli.services import evidence, investigations
from veltrix_cli.services.audit import current_actor
from veltrix_cli.services.investigations import Investigation
from veltrix_cli.services.scope_changes import ScopeChange

app = typer.Typer(help=_("Create and manage investigations within an authorized scope."), no_args_is_help=True)
STATUSES = ("active", "closed", "expired")
REF_HELP = _("INV-0001 or 1. Default: the investigation selected with `use` (VELTRIX_INVESTIGATION).")
RefArg = Annotated[str | None, typer.Argument(help=REF_HELP, envvar="VELTRIX_INVESTIGATION", show_envvar=False)]
ReasonOpt = Annotated[
    str | None,
    typer.Option(
        "--reason", "-r", help=_("Why the scope changes (amendment, ticket, email from the client). Required.")
    ),
]
ScopeTargetsOpt = Annotated[
    list[str] | None,
    typer.Option("--target", "-t", help=_("Target, as type:value or a value whose type is detected. Repeatable.")),
]
HISTORY_COLUMNS = [
    ("number", "#"),
    ("changed_at", _("Date")),
    ("change", _("Change")),
    ("summary", _("Details")),
    ("actor", _("By")),
    ("reason", _("Reason")),
]

scope_app = typer.Typer(
    help=_("Change the scope of an investigation over time: every change needs a reason and is kept."),
    no_args_is_help=True,
)
app.add_typer(scope_app, name="scope")


def _show(ctx: typer.Context, item: Investigation, history: list[ScopeChange] | None = None) -> None:
    output = context.get(ctx).output
    if output.json:
        payload = item.as_dict()
        if history is not None:
            payload["scope_history"] = [c.as_dict() for c in history]
        output.data(payload)
        return
    output.record(item.as_dict(), title=f"{item.ref} · {item.name}")
    if history and not output.csv:
        output.table(_history_rows(history), HISTORY_COLUMNS, title=_("Scope history"))


def _history_rows(history: list[ScopeChange]) -> list[dict[str, object]]:
    return [c.as_dict() | {"change": c.label(), "summary": c.summary()} for c in history]


def _reason(reason: str | None) -> str:
    return ask(reason, _("Reason of the change"))


def _targets(raw: list[str] | None) -> list[Target]:
    if not raw:
        raise ValidationError("give at least one target", hint="Add --target domain:example.org.")
    return [parse_target(t) for t in raw]


def _changed(ctx: typer.Context, message: str, item: Investigation, change: ScopeChange) -> None:
    output = context.get(ctx).output
    output.success(message)
    if output.json:
        output.data({"investigation": item.as_dict(), "change": change.as_dict()})


@app.command(
    "create",
    help=_(
        "Create an investigation. Passive collection is always authorized; direct contact with the targets "
        "only with --allow-direct."
    ),
)
@handle_errors
def create(
    ctx: typer.Context,
    name: Annotated[str | None, typer.Option("--name", "-n", help=_("Short name of the investigation."))] = None,
    purpose: Annotated[
        str | None, typer.Option("--purpose", "-p", help=_("Why it is authorized (mandate, ticket, engagement)."))
    ] = None,
    owner: Annotated[
        str | None, typer.Option("--owner", help=_("Person accountable for the scope. Default: the current user."))
    ] = None,
    targets: Annotated[
        list[str] | None,
        typer.Option(
            "--target", "-t", help=_("Target in scope, as type:value or a value whose type is detected. Repeatable.")
        ),
    ] = None,
    expires: Annotated[
        str, typer.Option("--expires", "-e", help=_("End of the authorization: 30d, 12h, 2w or a date."))
    ] = "30d",
    allow_direct: Annotated[
        bool,
        typer.Option(
            "--allow-direct",
            help=_(
                "Also authorize direct contact: one ordinary HTTPS request and one TLS handshake per in-scope "
                "target, as a visitor would. Never scanning or exploitation."
            ),
        ),
    ] = False,
) -> None:
    state = context.get(ctx)
    name = ask(name, _("Name"))
    purpose = ask(purpose, _("Purpose (mandate, ticket, engagement)"))
    owner = owner or current_actor()
    raw_targets = list(targets or [])
    if not raw_targets and interactive():
        state.output.info(
            _("Targets in scope, one per line (domain:example.org, 203.0.113.0/24…). Empty line to finish.")
        )
        while entry := typer.prompt(_("Target"), default="", show_default=False).strip():
            raw_targets.append(entry)
    if not raw_targets:
        raise ValidationError("the scope needs at least one target", hint="Add --target domain:example.org.")
    scope = Scope(
        owner=owner,
        purpose=purpose,
        expires_at=parse_expiry(expires),
        targets=tuple(parse_target(t) for t in raw_targets),
        methods=frozenset({Method.PASSIVE, Method.DIRECT} if allow_direct else {Method.PASSIVE}),
    )
    with state.database.session() as session:
        item = investigations.create(session, name=name, scope=scope)
    template = (
        _("{ref} created (passive + direct, until {date} UTC)")
        if allow_direct
        else _("{ref} created (passive, until {date} UTC)")
    )
    state.output.success(template.format(ref=item.ref, date=f"{item.expires_at:%Y-%m-%d %H:%M}"))
    _show(ctx, item)


@app.command("list", help=_("List the investigations."))
@handle_errors
def list_cmd(
    ctx: typer.Context,
    status: Annotated[
        str | None, typer.Option("--status", "-s", help=_("Only active, closed or expired investigations."))
    ] = None,
    owner: Annotated[str | None, typer.Option("--owner", help=_("Only the investigations of this owner."))] = None,
    search: Annotated[
        str | None, typer.Option("--search", "-q", help=_("Only names or purposes containing this text."))
    ] = None,
    limit: Annotated[
        int | None, typer.Option("--limit", "-l", min=1, max=10_000, help=_("Only the most recent ones."))
    ] = None,
) -> None:
    state = context.get(ctx)
    if status is not None and status not in STATUSES:
        raise ValidationError(
            "unknown status '{status}'", hint="Use one of: {known}.", status=status, known=", ".join(STATUSES)
        )
    with state.database.session() as session:
        items = investigations.list_all(session, status=status, owner=owner, search=search, limit=limit)
    if state.output.json:
        state.output.data([i.as_dict() for i in items])
        return
    state.output.table(
        [i.as_dict() | {"targets": len(i.targets), "status": _(i.status)} for i in items],
        [
            ("ref", _("Ref")),
            ("name", _("Name")),
            ("status", _("Status")),
            ("owner", _("Owner")),
            ("targets", _("Targets")),
            ("expires_at", _("Expires")),
        ],
        empty=_("No investigation yet. Create one with `veltrix investigation create`."),
    )


@app.command("show", help=_("Show one investigation and its scope."))
@handle_errors
def show(ctx: typer.Context, ref: RefArg = None) -> None:
    with context.get(ctx).database.session() as session:
        item = investigations.show(session, require_ref(ref))
        history = investigations.history(session, item.ref)
    _show(ctx, item, history)


@app.command(
    "extend",
    help=_("Move the end of the authorization later, with a reason. An expired investigation becomes active again."),
)
@handle_errors
def extend(
    ctx: typer.Context,
    ref: RefArg = None,
    expires: Annotated[
        str | None,
        typer.Option("--expires", "-e", help=_("New end, counted from now: 30d, 12h, 2w or a date.")),
    ] = None,
    reason: ReasonOpt = None,
) -> None:
    state = context.get(ctx)
    expires_at = parse_expiry(ask(expires, _("New end (30d, 2w, 2027-01-31)")))
    with state.database.session() as session:
        item, change = investigations.extend(session, require_ref(ref), expires_at, _reason(reason))
    _changed(
        ctx,
        _("{ref} authorized until {date} UTC").format(ref=item.ref, date=f"{item.expires_at:%Y-%m-%d %H:%M}"),
        item,
        change,
    )


@scope_app.command("add", help=_("Add targets to the scope, with a reason."))
@handle_errors
def scope_add(
    ctx: typer.Context, ref: RefArg = None, targets: ScopeTargetsOpt = None, reason: ReasonOpt = None
) -> None:
    state = context.get(ctx)
    wanted = _targets(targets)
    with state.database.session() as session:
        item, change = investigations.add_targets(session, require_ref(ref), wanted, _reason(reason))
    skipped = len(set(wanted)) - len(change.targets)
    _changed(ctx, _("{count} target(s) added to {ref}").format(count=len(change.targets), ref=item.ref), item, change)
    if skipped:
        state.output.info(_("{count} target(s) were already in the scope.").format(count=skipped))


@scope_app.command(
    "remove",
    help=_("Take targets out of the scope, with a reason. What was collected on them stays, marked out of scope."),
)
@handle_errors
def scope_remove(
    ctx: typer.Context, ref: RefArg = None, targets: ScopeTargetsOpt = None, reason: ReasonOpt = None
) -> None:
    state = context.get(ctx)
    wanted = _targets(targets)
    with state.database.session() as session:
        item, change = investigations.remove_targets(session, require_ref(ref), wanted, _reason(reason))
    _changed(
        ctx, _("{count} target(s) removed from {ref}").format(count=len(change.targets), ref=item.ref), item, change
    )


@scope_app.command(
    "allow-direct",
    help=_(
        "Also authorize direct contact: one ordinary HTTPS request and one TLS handshake per in-scope target. "
        "A reason is required."
    ),
)
@handle_errors
def scope_allow_direct(ctx: typer.Context, ref: RefArg = None, reason: ReasonOpt = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        item, change = investigations.set_direct(session, require_ref(ref), True, _reason(reason))
    _changed(ctx, _("{ref} now allows direct contact").format(ref=item.ref), item, change)


@scope_app.command(
    "passive-only", help=_("Withdraw direct contact: only passive collection stays authorized. A reason is required.")
)
@handle_errors
def scope_passive_only(ctx: typer.Context, ref: RefArg = None, reason: ReasonOpt = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        item, change = investigations.set_direct(session, require_ref(ref), False, _reason(reason))
    _changed(ctx, _("{ref} now allows passive collection only").format(ref=item.ref), item, change)


@scope_app.command("history", help=_("Every change of the scope, oldest first, with its date, author and reason."))
@handle_errors
def scope_history(ctx: typer.Context, ref: RefArg = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        history = investigations.history(session, require_ref(ref))
    if state.output.json:
        state.output.data([c.as_dict() for c in history])
        return
    state.output.table(
        _history_rows(history),
        HISTORY_COLUMNS,
        empty=_("No change recorded: this investigation was created before the scope history existed."),
    )


@app.command("close", help=_("Close an investigation: its scope no longer authorizes anything."))
@handle_errors
def close(ctx: typer.Context, ref: RefArg = None) -> None:
    state = context.get(ctx)
    with state.database.session() as session:
        item = investigations.close(session, require_ref(ref))
    state.output.success(_("{ref} closed").format(ref=item.ref))
    if state.output.json:
        state.output.data(item.as_dict())


@app.command(
    "delete", help=_("Delete an investigation, its scope and its observations. The audit trail keeps a record.")
)
@handle_errors
def delete(
    ctx: typer.Context,
    ref: Annotated[str, typer.Argument(help=_("INV-0001 or 1."))],
    yes: bool = typer.Option(False, "--yes", "-y", help=_("Confirm without a prompt (required in scripts).")),
) -> None:
    state = context.get(ctx)
    if not yes:
        if not interactive():
            raise ValidationError("deletion needs confirmation", hint="Add --yes.")
        if not typer.confirm(_("Delete {ref} and all its data? This cannot be undone").format(ref=ref), default=False):
            state.output.info(_("Nothing deleted."))
            raise typer.Exit(1)
    with state.database.session() as session:
        deleted = investigations.delete(session, ref)
    with state.database.session() as session:
        removed = evidence.prune(session, evidence_dir())
    state.output.success(_("{ref} deleted").format(ref=deleted))
    state.output.detail(_("{count} evidence file(s) removed").format(count=removed))
    if state.output.json:
        state.output.data({"deleted": deleted})
