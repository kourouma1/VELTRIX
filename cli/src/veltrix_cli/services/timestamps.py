"""RFC 3161 timestamps of the seals, and the timestamp authorities the analyst trusts.

A seal is signed with the analyst's own key and dated by the local clock: it proves the evidence
did not change after sealing, not when that was. A timestamp from a third-party authority (TSA)
attests that the seal's manifest existed at the authority's time.

- **What is sent.** Only the SHA-256 of the manifest and a random nonce. The authority learns
  the analyst's address and the time of the request, nothing about the investigation.
- **What is kept.** The authority's answer (the DER TimeStampResp), unchanged.
- **Trust.** A token is checked against the root certificates the analyst trusts explicitly
  (`veltrix evidence tsa trust root.pem`), after comparing their fingerprint with the one the
  authority publishes. Public TSAs often chain to their own roots, which no system store holds.
  A token that verifies only against the root it carries itself is reported `untrusted`, with
  that root's fingerprint: it shows the token is consistent, not that its authority is genuine.
"""

import base64
import hashlib
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding
from rfc3161_client import (
    HashAlgorithm,
    PKIStatus,
    TimestampRequestBuilder,
    TimeStampResponse,
    VerificationError,
    VerifierBuilder,
    decode_timestamp_response,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from veltrix_cli.errors import NetworkError, NotFoundError, StorageError, ValidationError
from veltrix_cli.net import HttpResponse
from veltrix_cli.paths import ensure_private_dir
from veltrix_cli.sanitize import clean_text
from veltrix_cli.services import audit, seals
from veltrix_cli.services.investigations import get_row
from veltrix_cli.storage.database import Database
from veltrix_cli.storage.models import InvestigationRow, SealRow, SealTimestampRow

SHA256_OID = x509.ObjectIdentifier("2.16.840.1.101.3.4.2.1")
QUERY_TYPE = "application/timestamp-query"
REPLY_TYPE = "application/timestamp-reply"
MAX_TOKEN_BYTES = 100_000
MAX_ROOT_BYTES = 50_000
LABELS = {"ok": "valid", "untrusted": "untrusted", "invalid": "invalid"}  # words shown for a timestamp status
EXAMPLE_TSAS = ("https://freetsa.org/tsr", "https://zeitstempel.dfn.de")  # examples for hints: no trust implied


class Poster(Protocol):
    def post(self, url: str, body: bytes, *, content_type: str, accept: str, max_bytes: int = ...) -> HttpResponse: ...


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(Encoding.DER)


def _self_signed(certificate: x509.Certificate) -> bool:
    if certificate.subject != certificate.issuer:
        return False
    try:
        certificate.verify_directly_issued_by(certificate)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False
    return True


def _embedded(response: TimeStampResponse) -> list[x509.Certificate]:
    found = []
    for der in response.signed_data.certificates:
        try:
            found.append(x509.load_der_x509_certificate(der))
        except ValueError:
            continue
    return found


# -- the roots the analyst trusts -----------------------------------------------------------------


@dataclass(frozen=True)
class TrustedRoot:
    sha256: str
    subject: str
    not_after: datetime

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


def _root(certificate: x509.Certificate) -> TrustedRoot:
    return TrustedRoot(
        _sha256(_der(certificate)),
        clean_text(certificate.subject.rfc4514_string(), limit=300),
        certificate.not_valid_after_utc,
    )


def trust(session: Session, roots_dir: Path, path: Path) -> tuple[TrustedRoot, str]:
    """Trust the root certificate of a timestamp authority (a self-signed CA certificate, PEM or DER)."""
    try:
        raw = path.read_bytes()[: MAX_ROOT_BYTES + 1]
    except OSError as exc:
        raise ValidationError("cannot read {path}: {details}", path=path.name, details=exc.strerror) from exc
    if len(raw) > MAX_ROOT_BYTES:
        raise ValidationError("{path} is too large for a certificate", path=path.name)
    try:
        certificates = (
            x509.load_pem_x509_certificates(raw) if b"-----BEGIN" in raw else [x509.load_der_x509_certificate(raw)]
        )
    except ValueError as exc:
        raise ValidationError("{path} is not a certificate", path=path.name) from exc
    if len(certificates) != 1:
        raise ValidationError("{path} must hold exactly one certificate", path=path.name)
    [certificate] = certificates
    try:
        is_ca = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    if not is_ca or not _self_signed(certificate):
        raise ValidationError(
            "{path} is not a root certificate (a self-signed CA)",
            hint="Trust the root of the authority's chain, as the authority publishes it.",
            path=path.name,
        )
    root = _root(certificate)
    ensure_private_dir(roots_dir)
    target = roots_dir / f"{root.sha256}.pem"
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ValidationError("this root is already trusted ({fingerprint})", fingerprint=root.sha256[:16]) from None
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(certificate.public_bytes(Encoding.PEM))
    audit.record(session, "evidence.tsa_trust", details={"root_sha256": root.sha256})
    return root, _sha256(raw)  # some authorities publish the hash of the file, not of the certificate


def _load(roots_dir: Path) -> list[x509.Certificate]:
    """The trusted roots. A file whose content does not match its name is ignored."""
    if not roots_dir.is_dir():
        return []
    found = []
    for path in sorted(roots_dir.glob("*.pem")):
        try:
            certificate = x509.load_pem_x509_certificate(path.read_bytes()[:MAX_ROOT_BYTES])
        except (OSError, ValueError):
            continue
        if f"{_sha256(_der(certificate))}.pem" == path.name:
            found.append(certificate)
    return found


def list_roots(roots_dir: Path) -> list[TrustedRoot]:
    return [_root(c) for c in _load(roots_dir)]


def untrust(session: Session, roots_dir: Path, prefix: str) -> TrustedRoot:
    value = prefix.strip().lower()
    matches = [r for r in list_roots(roots_dir) if len(value) >= 8 and r.sha256.startswith(value)]
    if len(matches) != 1:
        raise NotFoundError(
            "no single trusted root matches '{prefix}'",
            hint="See `veltrix evidence tsa list` and give 8+ characters of its fingerprint.",
            prefix=prefix,
        )
    (roots_dir / f"{matches[0].sha256}.pem").unlink()
    audit.record(session, "evidence.tsa_untrust", details={"root_sha256": matches[0].sha256})
    return matches[0]


# -- checking a token ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TokenCheck:
    status: str  # ok | untrusted | invalid
    detail: str | None
    gen_time: datetime | None
    root_sha256: str | None  # the root the token chains to (trusted or carried by the token)


def _verifies(response: TimeStampResponse, digest: bytes, roots: list[x509.Certificate], nonce: int | None) -> bool:
    if not roots:
        return False
    try:
        return VerifierBuilder(roots=list(roots), nonce=nonce).build().verify(response, digest)
    except (VerificationError, ValueError):
        return False


def _chain_root(response: TimeStampResponse, digest: bytes, roots: list[x509.Certificate]) -> str | None:
    """The fingerprint of the one root among `roots` the token verifies against."""
    for root in roots:
        if _verifies(response, digest, [root], None):
            return _sha256(_der(root))
    return None


def _problem(token: bytes, manifest: bytes) -> tuple[TimeStampResponse | None, str | None]:
    """The decoded token, or why it cannot cover this manifest."""
    try:
        response = decode_timestamp_response(token)
        info = response.tst_info
    except ValueError:
        return None, "not a timestamp response"
    reason = None
    if PKIStatus(response.status) != PKIStatus.GRANTED:
        reason = "the authority did not grant the timestamp"
    elif info.message_imprint.hash_algorithm != SHA256_OID:
        reason = "the token is not over a SHA-256 hash"
    elif info.message_imprint.message != hashlib.sha256(manifest).digest():
        reason = "the token covers another manifest"
    return response, reason


def check_token(token: bytes, manifest: bytes, trusted: list[x509.Certificate], nonce: int | None = None) -> TokenCheck:
    """Check a timestamp token against the manifest it should cover and the trusted roots."""
    response, reason = _problem(token, manifest)
    if response is None or reason is not None:
        return TokenCheck("invalid", reason, response.tst_info.gen_time if response else None, None)
    gen_time = response.tst_info.gen_time
    digest = hashlib.sha256(manifest).digest()
    if _verifies(response, digest, trusted, nonce):
        return TokenCheck("ok", None, gen_time, _chain_root(response, digest, trusted))
    carried = [c for c in _embedded(response) if _self_signed(c)]
    if _verifies(response, digest, carried, nonce):
        root = _chain_root(response, digest, carried)
        return TokenCheck("untrusted", "its authority's root is not among the roots you trust", gen_time, root)
    return TokenCheck("invalid", "the signature or the certificate chain does not verify", gen_time, None)


# -- requesting ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Timestamp:
    seal: str
    tsa: str
    gen_time: datetime
    serial: str
    policy: str
    root_sha256: str | None
    requested_at: datetime

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


def host(url: str) -> str:
    return urlsplit(url).hostname or url


def _model(row: SealTimestampRow, seal: str) -> Timestamp:
    return Timestamp(seal, row.tsa_url, row.gen_time, row.serial, row.policy, row.root_sha256, row.requested_at)


def _seal_row(session: Session, ref: str) -> SealRow:
    number = seals.parse_ref(ref)
    row = session.scalar(select(SealRow).where(SealRow.number == number))
    if row is None:
        raise NotFoundError("seal {ref} does not exist", hint="List them with `veltrix evidence seals`.", ref=ref)
    return row


def obtain(http: Poster, tsa_url: str, manifest: bytes, trusted: list[x509.Certificate]) -> bytes:
    """Ask the authority for a token over the manifest; check it (nonce included) before returning it."""
    if not tsa_url.startswith("https://"):
        raise ValidationError("the timestamp authority must be an https:// URL")
    request = (
        TimestampRequestBuilder()
        .data(manifest)
        .hash_algorithm(HashAlgorithm.SHA256)
        .nonce(nonce=True)
        .cert_request(cert_request=True)
        .build()
    )
    response = http.post(
        tsa_url, request.as_bytes(), content_type=QUERY_TYPE, accept=REPLY_TYPE, max_bytes=MAX_TOKEN_BYTES
    )
    if response.status != 200:
        raise NetworkError(f"{host(tsa_url)} answered HTTP {response.status}")
    result = check_token(response.body, manifest, trusted, request.nonce)
    if result.status == "invalid":
        raise NetworkError(
            f"{host(tsa_url)} returned a timestamp that does not verify ({result.detail}); "
            "if its chain ends at a root it does not include, trust that root first"
        )
    return response.body


def timestamp(
    database: Database, http: Poster, ref: str, tsa_url: str, roots_dir: Path
) -> tuple[Timestamp, TokenCheck]:
    """Timestamp a seal at an authority. The network call happens outside any database transaction."""
    with database.session() as session:
        row = _seal_row(session, ref)
        manifest, seal_id, seal_ref = row.manifest.encode("utf-8"), row.id, row.ref
        if _sha256(manifest) != row.manifest_sha256:
            raise StorageError("{ref} was altered: it cannot be timestamped", ref=seal_ref)
    trusted = _load(roots_dir)
    token = obtain(http, tsa_url, manifest, trusted)
    result = check_token(token, manifest, trusted)
    info = decode_timestamp_response(token).tst_info
    with database.session() as session:
        stored = SealTimestampRow(
            seal_id=seal_id,
            tsa_url=tsa_url,
            token=token,
            gen_time=info.gen_time,
            serial=str(info.serial_number)[:80],
            policy=info.policy.dotted_string[:128],
            root_sha256=result.root_sha256,
            requested_at=datetime.now(UTC),
        )
        session.add(stored)
        session.flush()
        audit.record(
            session,
            "evidence.timestamp",
            object_ref=seal_ref,
            details={"tsa": host(tsa_url), "serial": stored.serial, "gen_time": info.gen_time.isoformat()},
        )
        return _model(stored, seal_ref), result


def list_timestamps(session: Session, ref: str) -> list[Timestamp]:
    investigation = get_row(session, ref)
    rows = session.execute(
        select(SealTimestampRow, SealRow.number)
        .join(SealRow, SealRow.id == SealTimestampRow.seal_id)
        .where(SealRow.investigation_id == investigation.id)
        .order_by(SealRow.number, SealTimestampRow.gen_time)
    )
    return [_model(row, f"S-{number:04d}") for row, number in rows]


@dataclass(frozen=True)
class TimestampCheck:
    seal: str
    tsa: str
    gen_time: datetime | None
    status: str  # ok | untrusted | invalid
    detail: str | None
    root_sha256: str | None

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


def check(session: Session, roots_dir: Path, investigation: InvestigationRow) -> list[TimestampCheck]:
    """Check every timestamp of the investigation's seals against the current manifests and trusted roots."""
    trusted = _load(roots_dir)
    rows = session.execute(
        select(SealTimestampRow, SealRow)
        .join(SealRow, SealRow.id == SealTimestampRow.seal_id)
        .where(SealRow.investigation_id == investigation.id)
        .order_by(SealRow.number, SealTimestampRow.gen_time)
    )
    results = []
    for stamp, seal_row in rows:
        result = check_token(stamp.token, seal_row.manifest.encode("utf-8"), trusted)
        results.append(
            TimestampCheck(
                seal_row.ref, host(stamp.tsa_url), result.gen_time, result.status, result.detail, result.root_sha256
            )
        )
    return results


def export_tokens(session: Session, ref: str) -> list[dict[str, str]]:
    """The timestamps of a seal, for `seal-export`: each token is checkable on its own."""
    row = _seal_row(session, ref)
    stamps = session.scalars(
        select(SealTimestampRow).where(SealTimestampRow.seal_id == row.id).order_by(SealTimestampRow.gen_time)
    )
    return [{"tsa_url": s.tsa_url, "token": base64.b64encode(s.token).decode("ascii")} for s in stamps]


def check_exported(document: object, manifest: bytes, roots_dir: Path, seal: str = "—") -> list[TimestampCheck]:
    """Check the timestamps carried by an exported seal document."""
    entries = document.get("timestamps") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        return []
    trusted = _load(roots_dir)
    results = []
    for entry in entries[:20]:
        url = str(entry.get("tsa_url", "")) if isinstance(entry, dict) else ""
        try:
            token = base64.b64decode(str(entry["token"]), validate=True)
        except (KeyError, TypeError, ValueError):
            results.append(TimestampCheck(seal, host(url), None, "invalid", "not a timestamp response", None))
            continue
        result = check_token(token[:MAX_TOKEN_BYTES], manifest, trusted)
        results.append(
            TimestampCheck(seal, host(url), result.gen_time, result.status, result.detail, result.root_sha256)
        )
    return results
