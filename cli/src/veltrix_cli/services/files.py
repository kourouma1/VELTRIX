"""Files the analyst adds to an investigation: images and documents, analysed offline.

A file is checked before it is kept:

- it must be a regular file (not a folder, device or pipe), of 50 MB at most;
- its type is read from its content (magic bytes), never from its name: images (JPEG, PNG,
  TIFF, WebP, GIF), PDF and Office Open XML documents (DOCX, XLSX, PPTX); anything else is
  refused;
- it is stored once in the evidence store, named by its SHA-256, owner-only, and recorded as
  evidence of kind `file` (so it is sealed and verified like any other evidence). Only the file
  name is kept, not the folder it came from.

Nothing in the file is executed. It is parsed later by the file plugins, in an isolated process.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from veltrix_cli.domain.media import NAMES, sniff
from veltrix_cli.errors import NotFoundError, StorageError, ValidationError
from veltrix_cli.plugins.base import LocalFile
from veltrix_cli.sanitize import clean_text
from veltrix_cli.services import audit
from veltrix_cli.services.evidence import _file, _sha256, _write
from veltrix_cli.services.investigations import get_row
from veltrix_cli.storage.models import EvidenceRow
from veltrix_cli.storage.sequences import next_number

MAX_FILE_BYTES = 50_000_000
KIND = "file"
PLUGIN = "analyst"  # evidence supplied by the analyst, not collected by a plugin


def _read(path: Path) -> bytes:
    try:
        info = path.stat()
    except OSError as exc:
        raise ValidationError("cannot read {path}: {details}", path=path.name, details=exc.strerror) from exc
    if not path.is_file():
        raise ValidationError("{path} is not a regular file", path=path.name)
    if info.st_size > MAX_FILE_BYTES:
        raise ValidationError("{path} is larger than {limit} MB", path=path.name, limit=MAX_FILE_BYTES // 1_000_000)
    try:
        with path.open("rb") as handle:
            content = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ValidationError("cannot read {path}: {details}", path=path.name, details=exc.strerror) from exc
    if len(content) > MAX_FILE_BYTES:  # it grew while being read
        raise ValidationError("{path} is larger than {limit} MB", path=path.name, limit=MAX_FILE_BYTES // 1_000_000)
    if not content:
        raise ValidationError("{path} is empty", path=path.name)
    return content


@dataclass(frozen=True)
class StoredFile:
    ref: str
    name: str
    media_type: str
    size: int
    sha256: str
    added_at: datetime

    @property
    def format(self) -> str:
        return NAMES.get(self.media_type, self.media_type)

    @property
    def target(self) -> str:
        return f"file:{self.sha256}"

    def as_dict(self) -> dict[str, object]:
        return {**self.__dict__, "format": self.format, "target": self.target}


def _model(row: EvidenceRow) -> StoredFile:
    return StoredFile(
        row.ref, row.locator.removeprefix("file:"), row.media_type or "", row.size, row.sha256, row.retrieved_at
    )


def add(session: Session, root: Path, ref: str, path: Path) -> StoredFile:
    investigation = get_row(session, ref)
    if investigation.status != "active":
        raise ValidationError("{ref} is not active: no file can be added", ref=investigation.ref)
    content = _read(path)
    media_type = sniff(content)
    if media_type is None:
        raise ValidationError(
            "{path}: unsupported file type",
            hint="Supported: JPEG, PNG, TIFF, WebP and GIF images, PDF, DOCX, XLSX and PPTX documents.",
            path=path.name,
        )
    digest = _sha256(content)
    existing = session.scalar(
        select(EvidenceRow).where(
            EvidenceRow.investigation_id == investigation.id, EvidenceRow.kind == KIND, EvidenceRow.sha256 == digest
        )
    )
    if existing is not None:
        raise ValidationError(
            "this file is already in {ref} as {evidence}", ref=investigation.ref, evidence=existing.ref
        )
    try:
        _write(root, digest, content)
    except OSError as exc:
        raise StorageError("cannot store the file: {details}", details=exc.strerror) from exc
    row = EvidenceRow(
        number=next_number(session, "evidence"),
        investigation_id=investigation.id,
        run_id=None,
        plugin=PLUGIN,
        kind=KIND,
        locator="file:" + clean_text(path.name, limit=200),
        status=None,
        media_type=media_type,
        size=len(content),
        sha256=digest,
        original_sha256=digest,
        redacted=False,
        retrieved_at=datetime.now(UTC),
    )
    session.add(row)
    session.flush()
    # The audit keeps the type, size and hash: never the name, which can identify someone.
    audit.record(
        session,
        "file.add",
        object_ref=investigation.ref,
        details={"evidence": row.ref, "media_type": media_type, "size": row.size, "sha256": digest},
    )
    return _model(row)


def list_files(session: Session, ref: str) -> list[StoredFile]:
    investigation = get_row(session, ref)
    rows = session.scalars(
        select(EvidenceRow)
        .where(EvidenceRow.investigation_id == investigation.id, EvidenceRow.kind == KIND)
        .order_by(EvidenceRow.number)
    )
    return [_model(row) for row in rows]


def load(session: Session, root: Path, investigation_id: str, sha256: str) -> LocalFile:
    """The content of a file of the investigation, after checking its hash."""
    row = session.scalar(
        select(EvidenceRow).where(
            EvidenceRow.investigation_id == investigation_id, EvidenceRow.kind == KIND, EvidenceRow.sha256 == sha256
        )
    )
    if row is None:
        raise NotFoundError("file {sha256} is not in this investigation", sha256=sha256[:16])
    try:
        content = _file(root, sha256).read_bytes()
    except FileNotFoundError:
        raise StorageError("the file of {ref} is missing", ref=row.ref) from None
    if _sha256(content) != sha256:
        raise StorageError("the file of {ref} was modified: its hash no longer matches", ref=row.ref)
    return LocalFile(row.locator.removeprefix("file:"), row.media_type or "", sha256, content)


def evidence_id(session: Session, investigation_id: str, sha256: str) -> str | None:
    return session.scalar(
        select(EvidenceRow.id).where(
            EvidenceRow.investigation_id == investigation_id, EvidenceRow.kind == KIND, EvidenceRow.sha256 == sha256
        )
    )
