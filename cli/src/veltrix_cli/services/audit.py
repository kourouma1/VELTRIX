"""Audit trail: every change made with the CLI is recorded, append-only."""

import getpass
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from veltrix_cli.storage.models import AuditEventRow


def current_actor() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError):  # no user database entry (some containers)
        return "unknown"


def record(
    session: Session,
    action: str,
    *,
    object_ref: str | None = None,
    result: str = "success",
    details: dict[str, Any] | None = None,
) -> None:
    session.add(
        AuditEventRow(actor=current_actor(), action=action, object_ref=object_ref, result=result, details=details or {})
    )


@dataclass(frozen=True)
class AuditEvent:
    occurred_at: datetime
    actor: str
    action: str
    object_ref: str | None
    result: str
    details: dict[str, Any]


def list_events(
    session: Session,
    *,
    limit: int = 50,
    action: str | None = None,
    object_ref: str | None = None,
    since: datetime | None = None,
    result: str | None = None,
) -> list[AuditEvent]:
    query = select(AuditEventRow).order_by(AuditEventRow.occurred_at.desc()).limit(limit)
    if action:
        # `collection.` matches every collection event; a full name matches only that action.
        if action.endswith("."):
            query = query.where(AuditEventRow.action.startswith(action, autoescape=True))
        else:
            query = query.where(AuditEventRow.action == action)
    if since is not None:
        query = query.where(AuditEventRow.occurred_at >= since)
    if result:
        query = query.where(AuditEventRow.result == result)
    if object_ref:
        query = query.where(AuditEventRow.object_ref == object_ref)
    return [
        AuditEvent(r.occurred_at, r.actor, r.action, r.object_ref, r.result, r.details) for r in session.scalars(query)
    ]
