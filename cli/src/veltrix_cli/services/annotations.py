"""Notes and hypotheses of the analyst, kept apart from observed facts.

- A NOTE records context, a decision or a lead.
- A HYPOTHESIS is a possible explanation to test. Its status is `open`, `supported` or
  `refuted`, always with the analyst's reason. "Supported" means the analyst found evidence
  for it: it never turns the hypothesis into an observed fact, and nothing in the graph
  or the observations changes.

The audit trail records who added or changed what, never the text itself.
"""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from veltrix_cli.errors import NotFoundError, ValidationError
from veltrix_cli.i18n import N_
from veltrix_cli.sanitize import clean_text
from veltrix_cli.services import audit
from veltrix_cli.services.audit import current_actor
from veltrix_cli.services.investigations import get_row
from veltrix_cli.storage.models import AnnotationRow, InvestigationRow
from veltrix_cli.storage.sequences import next_number

MAX_TEXT = 4000
_REF = re.compile(r"^([NH])-?(\d{1,9})$", re.IGNORECASE)
_ENTITY = re.compile(r"^[a-z]{2,20}:\S.{0,2047}$")


class Kind(StrEnum):
    NOTE = "note"
    HYPOTHESIS = "hypothesis"


class Status(StrEnum):
    OPEN = "open"
    SUPPORTED = "supported"
    REFUTED = "refuted"


@dataclass(frozen=True)
class Annotation:
    ref: str
    investigation: str
    kind: str
    text: str
    about: str | None
    status: str | None
    status_reason: str | None
    author: str
    created_at: datetime
    updated_at: datetime

    def as_dict(self) -> dict[str, object]:
        label = "analyst_hypothesis" if self.kind == Kind.HYPOTHESIS else "analyst_note"
        return {"label": label, **self.__dict__}


def _model(row: AnnotationRow, investigation: str) -> Annotation:
    return Annotation(
        row.ref,
        investigation,
        row.kind,
        row.text,
        row.about,
        row.status,
        row.status_reason,
        row.author,
        row.created_at,
        row.updated_at,
    )


def _text(value: str, *, reason: bool = False) -> str:
    text = clean_text(value, limit=MAX_TEXT)
    if len(text) < 3:
        template = (
            N_("the reason must be 3 characters long at least")
            if reason
            else N_("the text must be 3 characters long at least")
        )
        raise ValidationError(template)
    return text


def _about(value: str | None) -> str | None:
    if value is None:
        return None
    about = clean_text(value, limit=2100).lower()
    if not _ENTITY.match(about):
        raise ValidationError(
            "'{value}' is not an entity",
            hint="Use an id from `veltrix entities list`, e.g. domain:example.org.",
            value=value,
        )
    return about


def add(session: Session, ref: str, kind: Kind, text: str, *, about: str | None = None) -> Annotation:
    investigation = get_row(session, ref)
    row = AnnotationRow(
        number=next_number(session, f"annotation.{kind.value}"),
        investigation_id=investigation.id,
        kind=kind.value,
        text=_text(text),
        about=_about(about),
        status=Status.OPEN.value if kind is Kind.HYPOTHESIS else None,
        author=current_actor(),
    )
    session.add(row)
    session.flush()
    audit.record(session, f"{kind.value}.add", object_ref=investigation.ref, details={"annotation": row.ref})
    return _model(row, investigation.ref)


def list_all(
    session: Session,
    ref: str,
    kind: Kind | None = None,
    *,
    status: Status | None = None,
    about: str | None = None,
    search: str | None = None,
) -> list[Annotation]:
    investigation = get_row(session, ref)
    query = select(AnnotationRow).where(AnnotationRow.investigation_id == investigation.id)
    if about:
        wanted = about.strip().lower()
        query = query.where(
            (func.lower(AnnotationRow.about) == wanted)
            | func.lower(AnnotationRow.about).endswith(":" + wanted, autoescape=True)
        )
    if search:
        query = query.where(func.lower(AnnotationRow.text).contains(search.strip().lower(), autoescape=True))
    if kind is not None:
        query = query.where(AnnotationRow.kind == kind.value)
    if status is not None:
        query = query.where(AnnotationRow.status == status.value)
    return [_model(row, investigation.ref) for row in session.scalars(query.order_by(AnnotationRow.number))]


def _get(session: Session, ref: str, kind: Kind) -> tuple[AnnotationRow, str]:
    match = _REF.match(ref.strip())
    letter = "H" if kind is Kind.HYPOTHESIS else "N"
    if not match or match.group(1).upper() != letter:
        template = (
            N_("'{ref}' is not a hypothesis reference") if letter == "H" else N_("'{ref}' is not a note reference")
        )
        raise ValidationError(template, hint="Expected {letter}-0001.", ref=ref, letter=letter)
    number = int(match.group(2))
    row = session.scalar(select(AnnotationRow).where(AnnotationRow.number == number, AnnotationRow.kind == kind.value))
    if row is None:
        raise NotFoundError("{ref} does not exist", ref=f"{letter}-{number:04d}")
    owner = session.get(InvestigationRow, row.investigation_id)
    return row, owner.ref if owner else "?"


def set_status(session: Session, ref: str, status: Status, reason: str | None) -> Annotation:
    row, investigation = _get(session, ref, Kind.HYPOTHESIS)
    if status is not Status.OPEN and not reason:
        raise ValidationError(
            "a hypothesis is marked supported or refuted only with a reason", hint='Add --reason "...".'
        )
    previous = row.status
    row.status = status.value
    row.status_reason = _text(reason, reason=True) if reason else None
    session.flush()
    audit.record(
        session,
        "hypothesis.update",
        object_ref=investigation,
        details={"annotation": row.ref, "from": previous, "to": status.value},
    )
    return _model(row, investigation)


def remove(session: Session, ref: str, kind: Kind) -> str:
    row, investigation = _get(session, ref, kind)
    removed = row.ref
    session.delete(row)
    audit.record(session, f"{kind.value}.remove", object_ref=investigation, details={"annotation": removed})
    return removed
