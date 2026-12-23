"""Document intelligence: metadata of a PDF or Office document (DOCX, XLSX, PPTX) the analyst added.

Documents are parsed in an isolated process (see `_isolated`): PDF by pypdf, Office documents by
reading two small XML parts of the archive (docProps/core.xml and docProps/app.xml) with
defusedxml, after checking the size and compression ratio of each part. Nothing in a document is
executed, no macro, link or embedded object is opened. Metadata is written by the software and
anyone can edit it: it is reported with a medium confidence at most.
"""

import zipfile
from datetime import datetime
from io import BytesIO
from typing import Any, ClassVar

from veltrix_cli.domain.media import DOCUMENT_TYPES, NAMES
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import AnalysisError, ValidationError
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import HIGH, MEDIUM, now
from veltrix_cli.plugins.builtin._isolated import run_isolated
from veltrix_cli.sanitize import clean_text

CONTENT_REASON = "Read from the document's structure."
META_REASON = "Read from the document's metadata, written by the software that saved it; anyone can edit it."
MAX_MEMBERS = 5_000
MAX_PART_BYTES = 1_000_000
MAX_RATIO = 100

_PDF = {
    "/Title": "document.title",
    "/Author": "document.author",
    "/Subject": "document.subject",
    "/Keywords": "document.keywords",
    "/Creator": "document.creator_tool",
    "/Producer": "document.producer",
}
_CORE = {
    "title": "document.title",
    "subject": "document.subject",
    "creator": "document.author",
    "keywords": "document.keywords",
    "lastModifiedBy": "document.last_modified_by",
    "revision": "document.revision",
    "created": "document.created_at",
    "modified": "document.modified_at",
}
_APP = {
    "Company": "document.company",
    "Manager": "document.manager",
    "Pages": "document.pages",
    "Slides": "document.slides",
}


def _text(value: object) -> str | None:
    text = clean_text(str(value).strip("\x00 "), limit=300) if value is not None else ""
    return text or None


class _Facts:
    def __init__(self, collected: datetime) -> None:
        self.collected = collected
        self.items: list[Observation] = []

    def add(self, kind: str, value: object, *, confidence: float = MEDIUM, reason: str = META_REASON) -> None:
        if (text := _text(value)) is not None:
            self.items.append(Observation(kind, text, "document", None, self.collected, "local", confidence, reason))


def _pdf(content: bytes, facts: _Facts) -> None:
    from pypdf import PdfReader  # noqa: PLC0415 - imported in the isolated process only

    reader = PdfReader(BytesIO(content), strict=False)
    encrypted = reader.is_encrypted
    facts.add("document.encrypted", "true" if encrypted else "false", confidence=HIGH, reason=CONTENT_REASON)
    if encrypted and not reader.decrypt(""):
        return  # protected by a password: neither metadata nor pages can be read
    facts.add("document.pages", len(reader.pages), confidence=HIGH, reason=CONTENT_REASON)
    info = reader.metadata
    if info is None:
        return
    for key, kind in _PDF.items():
        facts.add(kind, info.get(key))
    for kind, read in (("document.created_at", "creation_date"), ("document.modified_at", "modification_date")):
        try:
            stamp: datetime | None = getattr(info, read)
        except (ValueError, TypeError):  # a malformed PDF date
            stamp = None
        facts.add(kind, stamp.isoformat() if stamp else None)


def _part(archive: zipfile.ZipFile, name: str) -> bytes | None:
    try:
        member = archive.getinfo(name)
    except KeyError:
        return None
    if member.file_size > MAX_PART_BYTES or member.file_size > MAX_RATIO * max(member.compress_size, 1):
        raise AnalysisError("a metadata part of the document is too large ({name})", name=name)
    with archive.open(member) as handle:
        return handle.read(MAX_PART_BYTES + 1)[:MAX_PART_BYTES]


def _elements(body: bytes) -> list[tuple[str, str]]:
    from defusedxml.ElementTree import fromstring  # noqa: PLC0415 - refuses entities and external references

    root: Any = fromstring(body)
    return [(child.tag.rsplit("}", 1)[-1], (child.text or "").strip()) for child in root]


def _ooxml(content: bytes, facts: _Facts) -> None:
    with zipfile.ZipFile(BytesIO(content)) as archive:
        if len(archive.infolist()) > MAX_MEMBERS:
            raise AnalysisError("the document has too many parts to analyse")
        core, app = _part(archive, "docProps/core.xml"), _part(archive, "docProps/app.xml")
        facts.add(
            "document.macros",
            "true" if any(n.lower().endswith("vbaproject.bin") for n in archive.namelist()) else "false",
            confidence=HIGH,
            reason=CONTENT_REASON + " Macros are listed, never run.",
        )
    for name, value in _elements(core) if core else []:
        if name in _CORE:
            facts.add(_CORE[name], value)
    application: dict[str, str] = {}
    for name, value in _elements(app) if app else []:
        if name in _APP:
            facts.add(_APP[name], value)
        elif name in {"Application", "AppVersion"}:
            application[name] = value
    if application.get("Application"):
        facts.add(
            "document.application", " ".join(filter(None, (application["Application"], application.get("AppVersion"))))
        )


def analyse_document(content: bytes, media_type: str, collected_iso: str) -> list[Observation]:
    """Document facts. Runs in the isolated process: pure, no network, no file written."""
    facts = _Facts(datetime.fromisoformat(collected_iso))
    facts.add("document.format", NAMES.get(media_type, media_type), confidence=HIGH, reason=CONTENT_REASON)
    if media_type == "application/pdf":
        _pdf(content, facts)
    else:
        _ooxml(content, facts)
    return facts.items


class DocumentMetaPlugin(Plugin):
    name: ClassVar[str] = "document-meta"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "Document metadata (PDF, DOCX, XLSX, PPTX): author, software, dates, company, pages."
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "document"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.FILE})
    method: ClassVar[str] = "local"
    media_types: ClassVar[tuple[str, ...]] = DOCUMENT_TYPES

    def validate(self, target: Target, context: PluginContext) -> None:
        if target.type is not TargetType.FILE or context.require_file().media_type not in DOCUMENT_TYPES:
            raise ValidationError("this plugin reads PDF and Office documents only")

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        file = context.require_file()
        result: list[Observation] = run_isolated(analyse_document, file.content, file.media_type, now().isoformat())
        return result

    def health_check(self, context: PluginContext) -> Health:
        try:
            import defusedxml  # noqa: PLC0415, F401
            import pypdf  # noqa: PLC0415, F401
        except ImportError:  # pragma: no cover - dependencies of the CLI
            return Health(HealthStatus.UNAVAILABLE, "pypdf or defusedxml is not installed")
        return Health(HealthStatus.OK, "offline analysis of added documents, in an isolated process")
