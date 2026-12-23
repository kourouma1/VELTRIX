"""Evidence: the raw responses received from sources during collection, kept with their hash.

During a run, the plugin's HTTP and DNS clients are wrapped by recorders. Each response is
stored as a file named by the SHA-256 of its content, readable by its owner only, and described
in the `evidence` table: plugin, run, URL or DNS query, status, type, size, retrieval time.

- `original_sha256` is the hash of what the source sent. When a plugin removes personal data
  before storage (RDAP contacts), `sha256` is the hash of the stored, redacted content and
  `redacted` is true: the stored file is not the original, and the report says so.
- `verify` recomputes the hash of every stored file: a missing or modified file is reported.
- Nothing here is sent anywhere. Exports are written on request, to a file, and audited.
"""

import dataclasses
import hashlib
import logging
import os
import re
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from veltrix_cli.domain.targets import TargetType
from veltrix_cli.errors import NotFoundError, StorageError, ValidationError
from veltrix_cli.net import AllowHost, DnsAnswer, HttpClient, HttpResponse, Resolver, TlsInfo, TlsProber
from veltrix_cli.paths import ensure_private_dir
from veltrix_cli.sanitize import clean_text
from veltrix_cli.services import audit, seals
from veltrix_cli.services.investigations import get_row
from veltrix_cli.storage.models import CollectionRunRow, EvidenceRow, InvestigationRow, ObservationRow
from veltrix_cli.storage.sequences import next_number

log = logging.getLogger("veltrix.evidence")
MAX_ITEMS_PER_RUN = 50
MAX_ITEMS_CEILING = 2000  # a plugin asking many sources may keep more, if each answer is small
MAX_BYTES_PER_RUN = 30_000_000
_REF = re.compile(r"^(?:EV-)?(\d{1,9})$", re.IGNORECASE)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

Redactor = Callable[[str, bytes], bytes]


@dataclass(frozen=True)
class RawResponse:
    kind: str  # http | dns | tls
    locator: str
    status: int | None
    media_type: str | None
    body: bytes  # content to store (redacted if `redacted`)
    original_sha256: str
    redacted: bool
    retrieved_at: datetime


@dataclass
class Recorder:
    """Collects the raw responses of one run, within limits. Plugins may call in parallel."""

    items: list[RawResponse] = field(default_factory=list)
    size: int = 0
    dropped: int = 0
    max_items: int = MAX_ITEMS_PER_RUN
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(self, item: RawResponse) -> None:
        with self._lock:
            limit = min(self.max_items, MAX_ITEMS_CEILING)
            if len(self.items) >= limit or self.size + len(item.body) > MAX_BYTES_PER_RUN:
                self.dropped += 1
                return
            self.items.append(item)
            self.size += len(item.body)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RecordingHttp:
    """HTTP client given to a plugin: same calls, and every response is kept as evidence."""

    def __init__(self, inner: HttpClient, recorder: Recorder, redact: Redactor) -> None:
        self._inner = inner
        self._recorder = recorder
        self._redact = redact

    def get_json(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:  # the request headers (an API key) are never part of the evidence
        response = self._inner.get_json(
            url, max_bytes=max_bytes, timeout=timeout, allow_host=allow_host, headers=headers
        )
        stored = self._redact(response.url, response.body)
        self._recorder.add(
            RawResponse(
                kind="http",
                locator=clean_text(response.url, limit=2048),
                status=response.status,
                media_type=response.media_type,
                body=stored,
                original_sha256=_sha256(response.body),
                redacted=stored != response.body,
                retrieved_at=datetime.now(UTC),
            )
        )
        return response

    def post(
        self,
        url: str,
        body: bytes,
        *,
        content_type: str,
        accept: str,
        max_bytes: int = 100_000,
        headers: Mapping[str, str] | None = None,
        allow_host: AllowHost | None = None,
    ) -> HttpResponse:
        """The answer is kept; the request, its headers (an API key) included, is not."""
        response = self._inner.post(
            url,
            body,
            content_type=content_type,
            accept=accept,
            max_bytes=max_bytes,
            headers=headers,
            allow_host=allow_host,
        )
        stored = self._redact(response.url, response.body)
        self._recorder.add(
            RawResponse(
                kind="http",
                locator=clean_text(url, limit=2048),
                status=response.status,
                media_type=response.media_type,
                body=stored,
                original_sha256=_sha256(response.body),
                redacted=stored != response.body,
                retrieved_at=datetime.now(UTC),
            )
        )
        return response

    def get_feed(
        self,
        url: str,
        *,
        cache_dir: Path | None,
        max_age: timedelta,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
    ) -> HttpResponse:
        """A list read from the private copy is kept too: each run holds the list it was compared with.

        Its retrieval time is the time the source sent it, not the time of this run.
        """
        response = self._inner.get_feed(
            url, cache_dir=cache_dir, max_age=max_age, max_bytes=max_bytes, timeout=timeout, allow_host=allow_host
        )
        stored = self._redact(response.url, response.body)
        self._recorder.add(
            RawResponse(
                kind="http",
                locator=clean_text(url, limit=2048),
                status=response.status,
                media_type=response.media_type,
                body=stored,
                original_sha256=_sha256(response.body),
                redacted=stored != response.body,
                retrieved_at=response.fetched_at or datetime.now(UTC),
            )
        )
        return response

    def get_page(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
    ) -> HttpResponse:
        response = self._inner.get_page(url, max_bytes=max_bytes, timeout=timeout, allow_host=allow_host)
        original = http_message(response, redact_cookies=False)
        stored = http_message(response, redact_cookies=True)
        self._recorder.add(
            RawResponse(
                kind="http",
                locator=clean_text(response.url, limit=2048),
                status=response.status,
                media_type="message/http",
                body=stored,
                original_sha256=_sha256(original),
                redacted=stored != original,
                retrieved_at=datetime.now(UTC),
            )
        )
        return response

    def get_source_page(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
        allow_host: AllowHost | None = None,
        follow_redirects: bool = True,
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:  # the page body goes through the plugin's redaction: profile pages are personal data
        response = self._inner.get_source_page(
            url,
            max_bytes=max_bytes,
            timeout=timeout,
            allow_host=allow_host,
            follow_redirects=follow_redirects,
            headers=headers,
        )
        original = http_message(response, redact_cookies=False)
        kept = dataclasses.replace(response, body=self._redact(response.url, response.body))
        stored = http_message(kept, redact_cookies=True)
        self._recorder.add(
            RawResponse(
                kind="http",
                locator=clean_text(response.url, limit=2048),
                status=response.status,
                media_type="message/http",
                body=stored,
                original_sha256=_sha256(original),
                redacted=stored != original,
                retrieved_at=datetime.now(UTC),
            )
        )
        return response


def http_message(response: HttpResponse, *, redact_cookies: bool) -> bytes:
    """Status line, headers and body of a page, as received. Cookie values can be session secrets:
    with `redact_cookies` they are replaced, the cookie names and attributes are kept."""
    lines = [f"HTTP {response.status}", f"x-veltrix-url: {response.url}"]
    for name, value in response.headers:
        shown = value
        if redact_cookies and name == "set-cookie":
            cookie, _sep, attributes = value.partition(";")
            shown = cookie.split("=", 1)[0].strip() + "=<redacted>" + (";" + attributes if attributes else "")
        lines.append(f"{name}: {shown}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "replace") + response.body


def tls_locator(host: str) -> str:
    """How a certificate is referred to; an observation names it in `extra["evidence_locator"]`."""
    return clean_text(f"tls://{host}:443", limit=2048)


class RecordingTls:
    """TLS client given to a direct plugin: the server's certificate is kept as evidence (DER)."""

    def __init__(self, inner: TlsProber, recorder: Recorder) -> None:
        self._inner = inner
        self._recorder = recorder

    def probe(self, host: str) -> TlsInfo:
        info = self._inner.probe(host)
        if info.certificate:
            self._recorder.add(
                RawResponse(
                    kind="tls",
                    locator=tls_locator(info.host),
                    status=None,
                    media_type="application/pkix-cert",
                    body=info.certificate,
                    original_sha256=_sha256(info.certificate),
                    redacted=False,
                    retrieved_at=datetime.now(UTC),
                )
            )
        return info


def dns_text(name: str, rdtype: str, answer: DnsAnswer) -> bytes:
    """A readable, stable text form of a DNS answer. The resolver used is not written down."""
    result = "nxdomain" if not answer.exists else "answer" if answer.records else "nodata"
    lines = ["; VELTRIX OSINT - DNS answer", f"; query: {name} {rdtype}", f"; result: {result}"]
    if answer.ttl is not None:
        lines.append(f"; ttl: {answer.ttl}")
    lines += [f"{name}\t{answer.ttl or 0}\tIN\t{rdtype}\t{record}" for record in answer.records]
    return ("\n".join(lines) + "\n").encode()


class RecordingDns:
    """DNS client given to a plugin: same calls, and every answer is kept as evidence."""

    def __init__(self, inner: Resolver, recorder: Recorder) -> None:
        self._inner = inner
        self._recorder = recorder

    @property
    def nameservers(self) -> tuple[str, ...]:
        return self._inner.nameservers

    def query(self, name: str, rdtype: str) -> DnsAnswer:
        answer = self._inner.query(name, rdtype)
        body = dns_text(name, rdtype, answer)
        self._recorder.add(
            RawResponse(
                kind="dns",
                locator=clean_text(f"{name} {rdtype}", limit=2048),
                status=None,
                media_type="text/plain",
                body=body,
                original_sha256=_sha256(body),
                redacted=False,
                retrieved_at=datetime.now(UTC),
            )
        )
        return answer

    def reverse_name(self, address: str) -> str:
        return self._inner.reverse_name(address)


# -- storage ----------------------------------------------------------------------------------


def _file(root: Path, sha256: str) -> Path:
    if not _SHA256.match(sha256):
        raise StorageError("invalid evidence hash {sha256}", sha256=sha256[:80])
    return root / sha256[:2] / sha256


def _write(root: Path, sha256: str, body: bytes) -> None:
    """Content-addressed: a file already there with this name has this content."""
    target = _file(root, sha256)
    if target.exists():
        return
    ensure_private_dir(root)
    ensure_private_dir(target.parent)
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=".tmp-")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(body)
        Path(temporary).chmod(0o600)
        Path(temporary).replace(target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def store(
    session: Session, root: Path, investigation_id: str, run: CollectionRunRow, recorder: Recorder
) -> dict[str, str]:
    """Store the run's responses; return {URL: evidence id} to link observations read from them."""
    by_locator: dict[str, str] = {}
    try:
        for item in recorder.items:
            digest = _sha256(item.body)
            _write(root, digest, item.body)
            row = EvidenceRow(
                number=next_number(session, "evidence"),
                investigation_id=investigation_id,
                run_id=run.id,
                plugin=run.plugin,
                kind=item.kind,
                locator=item.locator,
                status=item.status,
                media_type=item.media_type,
                size=len(item.body),
                sha256=digest,
                original_sha256=item.original_sha256,
                redacted=item.redacted,
                retrieved_at=item.retrieved_at,
            )
            session.add(row)
            session.flush()
            by_locator[item.locator] = row.id
    except OSError as exc:
        raise StorageError("cannot store evidence: {details}", details=exc.strerror) from exc
    if recorder.dropped:
        log.warning("run of %s: %d responses not kept (evidence limits reached)", run.plugin, recorder.dropped)
    return by_locator


# -- reading ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class StoredEvidence:
    ref: str
    plugin: str
    kind: str
    locator: str
    status: int | None
    media_type: str | None
    size: int
    sha256: str
    original_sha256: str
    redacted: bool
    retrieved_at: datetime
    target: str | None

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


def _model(row: EvidenceRow, target: str | None) -> StoredEvidence:
    return StoredEvidence(
        row.ref,
        row.plugin,
        row.kind,
        row.locator,
        row.status,
        row.media_type,
        row.size,
        row.sha256,
        row.original_sha256,
        row.redacted,
        row.retrieved_at,
        target,
    )


def list_evidence(
    session: Session,
    ref: str,
    *,
    plugin: str | None = None,
    limit: int = 1000,
    kind: str | None = None,
    target: str | None = None,
    since: datetime | None = None,
) -> list[StoredEvidence]:
    investigation = get_row(session, ref)
    query = (
        select(EvidenceRow, CollectionRunRow.target_type, CollectionRunRow.target_value)
        .outerjoin(CollectionRunRow, EvidenceRow.run_id == CollectionRunRow.id)
        .where(EvidenceRow.investigation_id == investigation.id)
        .order_by(EvidenceRow.number)
        .limit(limit)
    )
    if plugin:
        query = query.where(EvidenceRow.plugin == plugin)
    if kind:
        query = query.where(EvidenceRow.kind == kind)
    if target:
        kind_part, _sep, rest = target.strip().partition(":")
        value = rest if kind_part.lower() in {t.value for t in TargetType} and rest else target.strip()
        query = query.where(func.lower(CollectionRunRow.target_value) == value.lower())
    if since is not None:
        query = query.where(EvidenceRow.retrieved_at >= since)
    return [_model(row, f"{kind}:{value}" if kind else None) for row, kind, value in session.execute(query)]


def parse_ref(ref: str) -> int:
    match = _REF.match(ref.strip())
    if not match:
        raise ValidationError("'{ref}' is not an evidence reference", hint="Expected EV-000001 or 1.", ref=ref)
    return int(match.group(1))


def _get(session: Session, ref: str) -> EvidenceRow:
    number = parse_ref(ref)
    row = session.scalar(select(EvidenceRow).where(EvidenceRow.number == number))
    if row is None:
        raise NotFoundError(
            "evidence {ref} does not exist", hint="List it with `veltrix evidence list`.", ref=f"EV-{number:06d}"
        )
    return row


def show(session: Session, ref: str) -> dict[str, object]:
    row = _get(session, ref)
    run = session.get(CollectionRunRow, row.run_id) if row.run_id else None
    linked = session.scalars(select(ObservationRow.id).where(ObservationRow.evidence_id == row.id)).all()
    owner = session.get(InvestigationRow, row.investigation_id)
    return {
        **_model(row, f"{run.target_type}:{run.target_value}" if run else None).as_dict(),
        "investigation": owner.ref if owner else None,
        "observations_linked": len(linked),
    }


def read(session: Session, root: Path, ref: str) -> tuple[EvidenceRow, bytes]:
    """The stored content, after checking its hash."""
    row = _get(session, ref)
    try:
        content = _file(root, row.sha256).read_bytes()
    except FileNotFoundError:
        raise StorageError("the file of {ref} is missing", ref=row.ref) from None
    if _sha256(content) != row.sha256:
        raise StorageError("the file of {ref} was modified: its hash no longer matches", ref=row.ref)
    return row, content


def export(session: Session, root: Path, ref: str, destination: Path, *, force: bool = False) -> tuple[str, Path]:
    from veltrix_cli.services.report import write  # noqa: PLC0415 (same safe writer as reports)

    row, content = read(session, root, ref)
    written = write(content, destination, force=force)
    audit.record(session, "evidence.export", object_ref=row.ref, details={"sha256": row.sha256, "size": row.size})
    return row.ref, written


@dataclass(frozen=True)
class Verification:
    ref: str
    status: str  # ok | missing | modified
    sha256: str

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


def _state(path: Path, sha256: str) -> str:
    if not path.exists():
        return "missing"
    return "ok" if _sha256(path.read_bytes()) == sha256 else "modified"


def verify(
    session: Session, root: Path, ref: str, keys_dir: Path | None = None
) -> tuple[list[Verification], list[seals.SealCheck]]:
    """Recompute the hash of every stored file, and check the seals of the investigation."""
    investigation = get_row(session, ref)
    rows = session.scalars(select(EvidenceRow).where(EvidenceRow.investigation_id == investigation.id))
    results = [Verification(row.ref, _state(_file(root, row.sha256), row.sha256), row.sha256) for row in rows]
    checks = seals.check(session, keys_dir, investigation) if keys_dir is not None else []
    failed = sum(r.status != "ok" for r in results)
    broken = sum(c.status != "ok" for c in checks)
    audit.record(
        session,
        "evidence.verify",
        object_ref=investigation.ref,
        result="success" if failed == 0 and broken == 0 else "failure",
        details={"checked": len(results), "failed": failed, "seals": len(checks), "seals_failed": broken},
    )
    return results, checks


def prune(session: Session, root: Path) -> int:
    """Delete the files no evidence row refers to any more (after an investigation is deleted)."""
    if not root.is_dir():
        return 0
    known = set(session.scalars(select(EvidenceRow.sha256).distinct()))
    removed = 0
    for path in root.glob("??/*"):
        if path.is_file() and _SHA256.match(path.name) and path.name not in known:
            path.unlink()
            removed += 1
    return removed
