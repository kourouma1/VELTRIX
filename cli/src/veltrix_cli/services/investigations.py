"""Investigations: creation with an authorized scope, changes of that scope, listing, closing, deletion."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from veltrix_cli.domain.scope import ALLOWED_METHODS, MAX_TARGETS, Method, Scope
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NotFoundError, ValidationError
from veltrix_cli.services import audit, scope_changes
from veltrix_cli.services.scope_changes import ScopeChange
from veltrix_cli.storage.models import AuditEventRow, InvestigationRow, ScopeTargetRow

_REF = re.compile(r"^(?:INV-)?(\d{1,6})$", re.IGNORECASE)


@dataclass(frozen=True)
class Investigation:
    ref: str
    name: str
    purpose: str
    owner: str
    status: str  # active | closed | expired
    methods: tuple[str, ...]
    targets: tuple[Target, ...]
    created_at: datetime
    expires_at: datetime
    closed_at: datetime | None

    def as_dict(self) -> dict[str, object]:
        return {
            "ref": self.ref,
            "name": self.name,
            "status": self.status,
            "owner": self.owner,
            "purpose": self.purpose,
            "methods": list(self.methods),
            "targets": [str(t) for t in self.targets],
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "closed_at": self.closed_at,
        }


def _status(row: InvestigationRow, now: datetime) -> str:
    if row.status == "closed":
        return "closed"
    return "expired" if now >= row.expires_at else "active"


def _to_model(row: InvestigationRow, now: datetime | None = None) -> Investigation:
    return Investigation(
        ref=row.ref,
        name=row.name,
        purpose=row.purpose,
        owner=row.owner,
        status=_status(row, now or datetime.now(UTC)),
        methods=tuple(row.methods),
        targets=tuple(Target(TargetType(t.type), t.value) for t in row.targets),
        created_at=row.created_at,
        expires_at=row.expires_at,
        closed_at=row.closed_at,
    )


def parse_ref(ref: str) -> int:
    match = _REF.match(ref.strip())
    if not match:
        raise ValidationError("'{ref}' is not an investigation reference", hint="Expected INV-0001 or 1.", ref=ref)
    return int(match.group(1))


def get_row(session: Session, ref: str) -> InvestigationRow:
    """The stored investigation, with its targets. Raises NotFoundError."""
    number = parse_ref(ref)
    row = session.scalar(
        select(InvestigationRow)
        .options(selectinload(InvestigationRow.targets), selectinload(InvestigationRow.changes))
        .where(InvestigationRow.number == number)
    )
    if row is None:
        raise NotFoundError(
            "investigation {ref} does not exist",
            hint="List them with `veltrix investigation list`.",
            ref=f"INV-{number:04d}",
        )
    return row


def _next_number(session: Session) -> int:
    """Next reference. A deleted investigation's reference is never given again: the audit trail
    (append-only) remembers every reference ever created."""
    highest = session.scalar(select(func.max(InvestigationRow.number))) or 0
    for ref in session.scalars(select(AuditEventRow.object_ref).where(AuditEventRow.action == "investigation.create")):
        if ref and (match := _REF.match(ref)):
            highest = max(highest, int(match.group(1)))
    return highest + 1


def create(session: Session, *, name: str, scope: Scope) -> Investigation:
    name = name.strip()
    if not 3 <= len(name) <= 200:
        raise ValidationError("the name must be 3 to 200 characters long")
    if scope.expired():
        raise ValidationError("the expiry date is already past")
    if scope.methods not in ALLOWED_METHODS:
        raise ValidationError("the scope must authorize passive collection, and may add direct contact")
    number = _next_number(session)
    row = InvestigationRow(
        number=number,
        name=name,
        purpose=scope.purpose.strip(),
        owner=scope.owner.strip(),
        status="active",
        methods=sorted(m.value for m in scope.methods),
        expires_at=scope.expires_at,
        targets=[
            ScopeTargetRow(position=i, type=t.type.value, value=t.value)
            for i, t in enumerate(dict.fromkeys(scope.targets))
        ],
    )
    scope_changes.log(
        row,
        scope_changes.CREATED,
        targets=[f"{t.type}:{t.value}" for t in row.targets],
        methods=row.methods,
        expires_at=row.expires_at,
    )
    session.add(row)
    session.flush()
    # The audit keeps the kinds and number of targets, not their values.
    kinds = sorted({t.type.value for t in scope.targets})
    audit.record(
        session,
        "investigation.create",
        object_ref=row.ref,
        details={"targets": len(row.targets), "kinds": kinds, "methods": row.methods},
    )
    return _to_model(row)


def list_all(
    session: Session,
    *,
    status: str | None = None,
    owner: str | None = None,
    search: str | None = None,
    limit: int | None = None,
) -> list[Investigation]:
    rows = session.scalars(
        select(InvestigationRow).options(selectinload(InvestigationRow.targets)).order_by(InvestigationRow.number)
    )
    items = [_to_model(r) for r in rows]
    words = (search or "").strip().lower()
    chosen = [
        i
        for i in items
        if (status is None or i.status == status)
        and (owner is None or i.owner.lower() == owner.strip().lower())
        and (not words or words in i.name.lower() or words in i.purpose.lower())
    ]
    return chosen[-limit:] if limit else chosen  # the most recent ones


def show(session: Session, ref: str) -> Investigation:
    return _to_model(get_row(session, ref))


def close(session: Session, ref: str) -> Investigation:
    row = get_row(session, ref)
    if row.status == "closed":
        raise ValidationError("{ref} is already closed", ref=row.ref)
    row.status = "closed"
    row.closed_at = datetime.now(UTC)
    audit.record(session, "investigation.close", object_ref=row.ref)
    return _to_model(row)


def delete(session: Session, ref: str) -> str:
    row = get_row(session, ref)
    deleted = row.ref
    session.delete(row)
    audit.record(session, "investigation.delete", object_ref=deleted)
    return deleted


def scope_of(row: InvestigationRow) -> Scope:
    """The authorized scope stored with an investigation."""
    targets = tuple(Target(TargetType(t.type), t.value) for t in row.targets)
    methods = frozenset(Method(m) for m in row.methods if m in Method._value2member_map_) or frozenset({Method.PASSIVE})
    return Scope(owner=row.owner, purpose=row.purpose, expires_at=row.expires_at, targets=targets, methods=methods)


# -- changes of the scope ---------------------------------------------------------------------


def _changeable(row: InvestigationRow, now: datetime, *, extending: bool = False) -> None:
    """A closed scope never changes; an expired one may only be extended."""
    if row.status == "closed":
        raise ValidationError(
            "{ref} is closed: its scope can no longer change",
            hint="Create a new investigation for new work.",
            ref=row.ref,
        )
    if not extending and now >= row.expires_at:
        raise ValidationError(
            "{ref} has expired: extend it before changing its scope",
            hint="veltrix investigation extend {ref} -e 30d -r REASON",
            ref=row.ref,
        )


def _current(row: InvestigationRow) -> list[Target]:
    return [Target(TargetType(t.type), t.value) for t in row.targets]


def _kinds(targets: Sequence[Target]) -> list[str]:
    return sorted({t.type.value for t in targets})


def add_targets(
    session: Session, ref: str, targets: Sequence[Target], reason: str, *, now: datetime | None = None
) -> tuple[Investigation, ScopeChange]:
    """Add targets to the scope. Targets already in it are left as they are."""
    now = now or datetime.now(UTC)
    reason = scope_changes.check_reason(reason)
    row = get_row(session, ref)
    _changeable(row, now)
    if any(t.type is TargetType.FILE for t in targets):
        raise ValidationError(
            "files are not scope targets", hint="Add them to an investigation with `veltrix file add`."
        )
    current = _current(row)
    new = [t for t in dict.fromkeys(targets) if t not in current]
    if not new:
        raise ValidationError("every target given is already in the scope")
    if len(current) + len(new) > MAX_TARGETS:
        raise ValidationError("a scope holds {count} targets at most", count=MAX_TARGETS)
    start = max((t.position for t in row.targets), default=-1) + 1
    row.targets.extend(ScopeTargetRow(position=start + i, type=t.type.value, value=t.value) for i, t in enumerate(new))
    row.updated_at = now
    change = scope_changes.log(row, scope_changes.TARGETS_ADDED, targets=[str(t) for t in new], reason=reason, now=now)
    audit.record(
        session, "investigation.scope.add", object_ref=row.ref, details={"targets": len(new), "kinds": _kinds(new)}
    )
    session.flush()
    return _to_model(row, now), change


def remove_targets(
    session: Session, ref: str, targets: Sequence[Target], reason: str, *, now: datetime | None = None
) -> tuple[Investigation, ScopeChange]:
    """Take targets out of the scope. What was already collected on them stays, marked out of scope."""
    now = now or datetime.now(UTC)
    reason = scope_changes.check_reason(reason)
    row = get_row(session, ref)
    _changeable(row, now)
    wanted = list(dict.fromkeys(targets))
    current = _current(row)
    for target in wanted:
        if target not in current:
            raise ValidationError(
                "{target} is not in the scope",
                hint="See the scope with `veltrix investigation show {ref}`.",
                target=str(target),
                ref=row.ref,
            )
    if len(wanted) >= len(current):
        raise ValidationError(
            "a scope keeps one target at least", hint="To stop all collection, close the investigation."
        )
    for stored in [t for t in row.targets if Target(TargetType(t.type), t.value) in wanted]:
        row.targets.remove(stored)
    row.updated_at = now
    change = scope_changes.log(
        row, scope_changes.TARGETS_REMOVED, targets=[str(t) for t in wanted], reason=reason, now=now
    )
    audit.record(
        session,
        "investigation.scope.remove",
        object_ref=row.ref,
        details={"targets": len(wanted), "kinds": _kinds(wanted)},
    )
    session.flush()
    return _to_model(row, now), change


def extend(
    session: Session, ref: str, expires_at: datetime, reason: str, *, now: datetime | None = None
) -> tuple[Investigation, ScopeChange]:
    """Move the end of the authorization later. An expired investigation becomes active again."""
    now = now or datetime.now(UTC)
    reason = scope_changes.check_reason(reason)
    row = get_row(session, ref)
    _changeable(row, now, extending=True)
    if expires_at <= row.expires_at:
        raise ValidationError(
            "the new expiry must be later than the current one ({date} UTC)",
            hint="To stop earlier, close the investigation.",
            date=f"{row.expires_at:%Y-%m-%d %H:%M}",
        )
    previous = row.expires_at
    row.expires_at = expires_at
    row.updated_at = now
    change = scope_changes.log(
        row,
        scope_changes.EXPIRY_EXTENDED,
        expires_at=expires_at,
        previous_expires_at=previous,
        reason=reason,
        now=now,
    )
    audit.record(
        session,
        "investigation.extend",
        object_ref=row.ref,
        details={
            "expires_at": expires_at.isoformat(timespec="seconds"),
            "previous_expires_at": previous.isoformat(timespec="seconds"),
        },
    )
    session.flush()
    return _to_model(row, now), change


def set_direct(
    session: Session, ref: str, allowed: bool, reason: str, *, now: datetime | None = None
) -> tuple[Investigation, ScopeChange]:
    """Allow direct contact with the targets, or withdraw it (passive collection only)."""
    now = now or datetime.now(UTC)
    reason = scope_changes.check_reason(reason)
    row = get_row(session, ref)
    _changeable(row, now)
    has_direct = Method.DIRECT.value in row.methods
    if allowed and has_direct:
        raise ValidationError("direct contact is already allowed for {ref}", ref=row.ref)
    if not allowed and not has_direct:
        raise ValidationError("{ref} already allows passive collection only", ref=row.ref)
    methods = [Method.DIRECT.value, Method.PASSIVE.value] if allowed else [Method.PASSIVE.value]
    row.methods = methods  # a new list: the JSON column sees the change
    row.updated_at = now
    kind = scope_changes.DIRECT_ALLOWED if allowed else scope_changes.DIRECT_WITHDRAWN
    change = scope_changes.log(row, kind, methods=methods, reason=reason, now=now)
    audit.record(
        session,
        "investigation.direct.allow" if allowed else "investigation.direct.withdraw",
        object_ref=row.ref,
        details={"methods": methods},
    )
    session.flush()
    return _to_model(row, now), change


def history(session: Session, ref: str) -> list[ScopeChange]:
    return scope_changes.history(get_row(session, ref))
