"""Investigations: creation with an authorized scope, listing, closing, deletion."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from veltrix_cli.domain.scope import ALLOWED_METHODS, Method, Scope
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NotFoundError, ValidationError
from veltrix_cli.services import audit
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
        .options(selectinload(InvestigationRow.targets))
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
