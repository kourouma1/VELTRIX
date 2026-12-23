"""Database models of the CLI (SQLite by default, PostgreSQL-compatible types)."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class UtcDateTime(TypeDecorator[datetime]):
    """Stores aware datetimes in UTC; SQLite returns naive values, given back as UTC."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime refused")
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _now() -> datetime:
    return datetime.now(UTC)


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class InvestigationRow(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    number: Mapped[int] = mapped_column(Integer, unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    owner: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    methods: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=lambda: ["passive"])
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=_now)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=_now, onupdate=_now)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)

    targets: Mapped[list["ScopeTargetRow"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", order_by="ScopeTargetRow.position"
    )
    changes: Mapped[list["ScopeChangeRow"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", order_by="ScopeChangeRow.position"
    )

    @property
    def ref(self) -> str:
        return f"INV-{self.number:04d}"


class ScopeTargetRow(Base):
    __tablename__ = "scope_targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)

    investigation: Mapped[InvestigationRow] = relationship(back_populates="targets")

    __table_args__ = (Index("ix_scope_targets_investigation", "investigation_id"),)


class ScopeChangeRow(Base):
    """One change of an authorized scope, in order, with who made it and why. Never rewritten."""

    __tablename__ = "scope_changes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    changed_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=_now)
    actor: Mapped[str] = mapped_column(String(200), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    investigation: Mapped[InvestigationRow] = relationship(back_populates="changes")

    __table_args__ = (UniqueConstraint("investigation_id", "position", name="uq_scope_changes_position"),)


class AuditEventRow(Base):
    """Append-only trail of what was done with the CLI. Never updated or deleted by the CLI."""

    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    occurred_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=_now)
    actor: Mapped[str] = mapped_column(String(200), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    object_ref: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result: Mapped[str] = mapped_column(String(16), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    __table_args__ = (Index("ix_audit_events_occurred_at", "occurred_at"),)


class CollectionRunRow(Base):
    """One execution of one plugin on one target, successful or not."""

    __tablename__ = "collection_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    plugin: Mapped[str] = mapped_column(String(100), nullable=False)
    plugin_version: Mapped[str] = mapped_column(String(50), nullable=False)
    target_type: Mapped[str] = mapped_column(String(20), nullable=False)
    target_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    started_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # success | failed
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    observation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (Index("ix_collection_runs_investigation", "investigation_id", "started_at"),)


class ObservationRow(Base):
    """An observed fact with its provenance. Seen again later: `last_seen_at` moves, no duplicate."""

    __tablename__ = "observations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    run_id: Mapped[str | None] = mapped_column(ForeignKey("collection_runs.id", ondelete="SET NULL"), nullable=True)
    entity_type: Mapped[str] = mapped_column(String(20), nullable=False)
    entity_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(100), nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    plugin: Mapped[str] = mapped_column(String(100), nullable=False)
    method: Mapped[str] = mapped_column(String(20), nullable=False)
    confidence: Mapped[float | None] = mapped_column(nullable=True)
    confidence_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification: Mapped[str] = mapped_column(String(20), nullable=False, default="unverified")
    first_seen_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    valid_until: Mapped[datetime | None] = mapped_column(UtcDateTime, nullable=True)
    extra: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    # raw response this fact was read from, when it can be told exactly (same URL); else see the run's evidence
    evidence_id: Mapped[str | None] = mapped_column(String(36), nullable=True)

    __table_args__ = (
        Index("ix_observations_investigation", "investigation_id", "entity_type", "entity_value"),
        Index("ix_observations_identity", "investigation_id", "plugin", "entity_value", "type"),
    )


class SequenceRow(Base):
    """Counters for public numbers (evidence, notes): a number is never given twice, even after a deletion."""

    __tablename__ = "sequences"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    value: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class EvidenceRow(Base):
    """A raw response received from a source during a run, stored as a file named by its SHA-256."""

    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    number: Mapped[int] = mapped_column(Integer, unique=True, nullable=False)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    run_id: Mapped[str | None] = mapped_column(ForeignKey("collection_runs.id", ondelete="SET NULL"), nullable=True)
    plugin: Mapped[str] = mapped_column(String(100), nullable=False)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)  # http | dns | tls
    locator: Mapped[str] = mapped_column(String(2048), nullable=False)  # URL, or "name TYPE" for DNS
    status: Mapped[int | None] = mapped_column(Integer, nullable=True)  # HTTP status
    media_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)  # of the stored content
    original_sha256: Mapped[str] = mapped_column(String(64), nullable=False)  # of what the source sent
    redacted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    retrieved_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)

    @property
    def ref(self) -> str:
        return f"EV-{self.number:06d}"

    __table_args__ = (
        Index("ix_evidence_investigation", "investigation_id", "retrieved_at"),
        Index("ix_evidence_sha256", "sha256"),
    )


class AnnotationRow(Base):
    """A note or a hypothesis of the analyst. Never an observed fact."""

    __tablename__ = "annotations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    number: Mapped[int] = mapped_column(Integer, nullable=False)  # one counter per kind: N-0001, H-0001
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # note | hypothesis
    text: Mapped[str] = mapped_column(Text, nullable=False)
    about: Mapped[str | None] = mapped_column(String(2100), nullable=True)  # entity id, e.g. domain:example.org
    status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # hypotheses: open | supported | refuted
    status_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    author: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=_now)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False, default=_now, onupdate=_now)

    @property
    def ref(self) -> str:
        return f"{'H' if self.kind == 'hypothesis' else 'N'}-{self.number:04d}"

    __table_args__ = (
        Index("ix_annotations_investigation", "investigation_id", "kind"),
        UniqueConstraint("kind", "number", name="uq_annotations_kind_number"),
    )


class SealRow(Base):
    """A signed manifest of an investigation's evidence at one moment (S-0001).

    The manifest lists every piece of evidence with its hash; it is signed with the local seal key
    and chained to the previous seal of the same investigation. It proves the evidence has not
    changed since the seal, as attested by that key; the time is the local clock's.
    """

    __tablename__ = "seals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    number: Mapped[int] = mapped_column(Integer, unique=True, nullable=False)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    sealed_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)
    reason: Mapped[str] = mapped_column(String(32), nullable=False)  # collect | manual
    items: Mapped[int] = mapped_column(Integer, nullable=False)
    manifest: Mapped[str] = mapped_column(Text, nullable=False)  # canonical JSON, the signed bytes
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    signature: Mapped[str] = mapped_column(String(200), nullable=False)  # base64 Ed25519 signature
    key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)  # SHA-256 of the public key

    @property
    def ref(self) -> str:
        return f"S-{self.number:04d}"

    __table_args__ = (Index("ix_seals_investigation", "investigation_id", "number"),)


class SealTimestampRow(Base):
    """An RFC 3161 timestamp of a seal: a third-party authority attests the manifest existed then.

    The authority received the SHA-256 of the manifest only. The token is kept as it was received;
    whether its authority is trusted is decided at check time, from the roots the analyst trusts.
    """

    __tablename__ = "seal_timestamps"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    seal_id: Mapped[str] = mapped_column(ForeignKey("seals.id", ondelete="CASCADE"), nullable=False)
    tsa_url: Mapped[str] = mapped_column(String(300), nullable=False)
    token: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # the DER TimeStampResp
    gen_time: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)  # the authority's time
    serial: Mapped[str] = mapped_column(String(80), nullable=False)
    policy: Mapped[str] = mapped_column(String(128), nullable=False)
    root_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)  # the chain's root, if embedded
    requested_at: Mapped[datetime] = mapped_column(UtcDateTime, nullable=False)  # the local clock

    __table_args__ = (Index("ix_seal_timestamps_seal", "seal_id"),)
