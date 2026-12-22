"""Reading stored observations and collection runs."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from veltrix_cli.errors import NotFoundError
from veltrix_cli.services.investigations import parse_ref
from veltrix_cli.storage.models import CollectionRunRow, InvestigationRow, ObservationRow


@dataclass(frozen=True)
class StoredObservation:
    entity: str
    type: str
    value: str
    source: str
    source_url: str | None
    plugin: str
    confidence: float | None
    confidence_reason: str | None
    verification: str
    first_seen_at: datetime
    last_seen_at: datetime
    valid_until: datetime | None
    extra: dict[str, Any]

    def as_dict(self) -> dict[str, object]:
        return {"kind": "observed_fact", **self.__dict__}


@dataclass(frozen=True)
class StoredRun:
    plugin: str
    plugin_version: str
    target: str
    status: str
    error: str | None
    observations: int
    started_at: datetime
    finished_at: datetime | None

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


def _investigation_id(session: Session, ref: str) -> str:
    number = parse_ref(ref)
    found = session.scalar(select(InvestigationRow.id).where(InvestigationRow.number == number))
    if found is None:
        raise NotFoundError(f"investigation INV-{number:04d} does not exist")
    return found


def list_observations(
    session: Session, ref: str, *, entity: str | None = None, type_prefix: str | None = None, limit: int = 500
) -> list[StoredObservation]:
    query = select(ObservationRow).where(ObservationRow.investigation_id == _investigation_id(session, ref))
    if entity:
        query = query.where(ObservationRow.entity_value == entity.strip().lower())
    if type_prefix:
        query = query.where(ObservationRow.type.startswith(type_prefix.strip().lower()))
    query = query.order_by(ObservationRow.entity_value, ObservationRow.type, ObservationRow.value).limit(limit)
    return [
        StoredObservation(
            f"{r.entity_type}:{r.entity_value}",
            r.type,
            r.value,
            r.source,
            r.source_url,
            r.plugin,
            r.confidence,
            r.confidence_reason,
            r.verification,
            r.first_seen_at,
            r.last_seen_at,
            r.valid_until,
            r.extra,
        )
        for r in session.scalars(query)
    ]


def list_runs(session: Session, ref: str, *, limit: int = 100) -> list[StoredRun]:
    query = (
        select(CollectionRunRow)
        .where(CollectionRunRow.investigation_id == _investigation_id(session, ref))
        .order_by(CollectionRunRow.started_at.desc())
        .limit(limit)
    )
    return [
        StoredRun(
            r.plugin,
            r.plugin_version,
            f"{r.target_type}:{r.target_value}",
            r.status,
            r.error,
            r.observation_count,
            r.started_at,
            r.finished_at,
        )
        for r in session.scalars(query)
    ]
