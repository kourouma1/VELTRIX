"""History of an authorized scope: what changed, when, by whom and why.

Every change of a scope after its creation needs a reason, kept here with the change. The
history is never rewritten: a target added then removed shows both entries. The audit trail
records the same changes without the target values or the reason.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from veltrix_cli.errors import ValidationError
from veltrix_cli.i18n import N_, _
from veltrix_cli.services.audit import current_actor
from veltrix_cli.storage.models import InvestigationRow, ScopeChangeRow

MIN_REASON = 10
MAX_REASON = 1000

CREATED = "created"
TARGETS_ADDED = "targets_added"
TARGETS_REMOVED = "targets_removed"
EXPIRY_EXTENDED = "expiry_extended"
DIRECT_ALLOWED = "direct_allowed"
DIRECT_WITHDRAWN = "direct_withdrawn"
KINDS = {
    CREATED: N_("created"),
    TARGETS_ADDED: N_("targets added"),
    TARGETS_REMOVED: N_("targets removed"),
    EXPIRY_EXTENDED: N_("expiry extended"),
    DIRECT_ALLOWED: N_("direct contact allowed"),
    DIRECT_WITHDRAWN: N_("direct contact withdrawn"),
}


def check_reason(reason: str | None) -> str:
    """The reason of a change, on one line. Required: a scope never changes without one."""
    text = " ".join((reason or "").split())
    if len(text) < MIN_REASON:
        raise ValidationError(
            "the reason must explain the change (10 characters at least)",
            hint='For example: -r "Amendment 2 of mandate ENG-1".',
        )
    if len(text) > MAX_REASON:
        raise ValidationError("the reason holds {count} characters at most", count=MAX_REASON)
    return text


def _date(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


@dataclass(frozen=True)
class ScopeChange:
    number: int
    changed_at: datetime
    actor: str
    kind: str
    targets: tuple[str, ...]
    methods: tuple[str, ...]
    expires_at: datetime | None
    previous_expires_at: datetime | None
    reason: str | None

    def summary(self) -> str:
        """The change in a few words, in the user's language."""
        if self.kind == CREATED:
            return _("{count} target(s), {methods}, until {date} UTC").format(
                count=len(self.targets), methods=" + ".join(self.methods), date=_short(self.expires_at)
            )
        if self.kind in (TARGETS_ADDED, TARGETS_REMOVED):
            return ", ".join(self.targets)
        if self.kind == EXPIRY_EXTENDED:
            return _("from {before} to {after} UTC").format(
                before=_short(self.previous_expires_at), after=_short(self.expires_at)
            )
        if self.kind == DIRECT_WITHDRAWN:
            return _("passive collection only")
        return _("one ordinary request per in-scope target")

    def label(self) -> str:
        return _(KINDS.get(self.kind, self.kind))

    def as_dict(self) -> dict[str, object]:
        return {
            "number": self.number,
            "changed_at": self.changed_at,
            "actor": self.actor,
            "kind": self.kind,
            "targets": list(self.targets),
            "methods": list(self.methods),
            "expires_at": self.expires_at,
            "previous_expires_at": self.previous_expires_at,
            "reason": self.reason,
        }


def _short(moment: datetime | None) -> str:
    return f"{moment:%Y-%m-%d %H:%M}" if moment else "—"


def _to_model(row: ScopeChangeRow) -> ScopeChange:
    details = row.details or {}
    return ScopeChange(
        number=row.position,
        changed_at=row.changed_at,
        actor=row.actor,
        kind=row.kind,
        targets=tuple(str(t) for t in details.get("targets", [])),
        methods=tuple(str(m) for m in details.get("methods", [])),
        expires_at=_date(details.get("expires_at")),
        previous_expires_at=_date(details.get("previous_expires_at")),
        reason=row.reason,
    )


def log(
    row: InvestigationRow,
    kind: str,
    *,
    targets: Iterable[str] = (),
    methods: Iterable[str] = (),
    expires_at: datetime | None = None,
    previous_expires_at: datetime | None = None,
    reason: str | None = None,
    now: datetime | None = None,
) -> ScopeChange:
    """Append one change to the history of an investigation."""
    details: dict[str, object] = {"targets": list(targets), "methods": list(methods)}
    if expires_at is not None:
        details["expires_at"] = expires_at.isoformat()
    if previous_expires_at is not None:
        details["previous_expires_at"] = previous_expires_at.isoformat()
    change = ScopeChangeRow(
        position=max((c.position for c in row.changes), default=0) + 1,
        changed_at=now or datetime.now(UTC),
        actor=current_actor(),
        kind=kind,
        details=details,
        reason=reason,
    )
    row.changes.append(change)
    return _to_model(change)


def history(row: InvestigationRow) -> list[ScopeChange]:
    """Every change of the scope, oldest first. Investigations from before the history have none."""
    return [_to_model(c) for c in sorted(row.changes, key=lambda c: c.position)]
