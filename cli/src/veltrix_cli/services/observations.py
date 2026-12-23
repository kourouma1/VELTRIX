"""Reading stored observations and collection runs."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from veltrix_cli.services.investigations import get_row
from veltrix_cli.storage.models import CollectionRunRow, ObservationRow


@dataclass(frozen=True)
class StoredObservation:
    entity: str
    type: str
    value: str
    source: str
    source_url: str | None
    plugin: str
    method: str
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
    return get_row(session, ref).id


class Sort(StrEnum):
    ENTITY = "entity"
    TYPE = "type"
    CONFIDENCE = "confidence"
    RECENT = "recent"


def list_observations(
    session: Session,
    ref: str,
    *,
    entity: str | None = None,
    type_prefix: str | None = None,
    limit: int = 500,
    plugin: str | None = None,
    source: str | None = None,
    min_confidence: float | None = None,
    since: datetime | None = None,
    search: str | None = None,
    sort: Sort = Sort.ENTITY,
) -> list[StoredObservation]:
    row = ObservationRow
    query = select(row).where(row.investigation_id == _investigation_id(session, ref))
    if entity:
        query = query.where(row.entity_value == entity.strip().lower())
    if type_prefix:
        query = query.where(row.type.startswith(type_prefix.strip().lower(), autoescape=True))
    if plugin:
        query = query.where(row.plugin == plugin)
    if source:
        query = query.where(func.lower(row.source) == source.strip().lower())
    if min_confidence is not None:
        query = query.where(row.confidence >= min_confidence)
    if since is not None:
        query = query.where(row.last_seen_at >= since)
    if search:
        query = query.where(func.lower(row.value).contains(search.strip().lower(), autoescape=True))
    order = {
        Sort.ENTITY: (row.entity_value, row.type, row.value),
        Sort.TYPE: (row.type, row.entity_value, row.value),
        Sort.CONFIDENCE: (row.confidence.desc(), row.entity_value, row.type),
        Sort.RECENT: (row.last_seen_at.desc(), row.entity_value, row.type),
    }[sort]
    query = query.order_by(*order).limit(limit)
    return [
        StoredObservation(
            f"{r.entity_type}:{r.entity_value}",
            r.type,
            r.value,
            r.source,
            r.source_url,
            r.plugin,
            r.method,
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


def list_runs(
    session: Session,
    ref: str,
    *,
    limit: int = 100,
    status: str | None = None,
    plugin: str | None = None,
    since: datetime | None = None,
) -> list[StoredRun]:
    query = select(CollectionRunRow).where(CollectionRunRow.investigation_id == _investigation_id(session, ref))
    if status:
        query = query.where(CollectionRunRow.status == status)
    if plugin:
        query = query.where(CollectionRunRow.plugin == plugin)
    if since is not None:
        query = query.where(CollectionRunRow.started_at >= since)
    query = query.order_by(CollectionRunRow.started_at.desc()).limit(limit)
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
