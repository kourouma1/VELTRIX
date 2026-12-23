"""Seals: signed manifests of an investigation's evidence.

A seal lists every piece of evidence of an investigation (number, kind, locator, retrieval time,
hashes) in a canonical JSON manifest, signs it with the local Ed25519 seal key and chains it to the
previous seal of the same investigation. `collect` seals after storing evidence; `evidence seal`
seals on request.

What a seal proves, and what it does not:

- the listed evidence has not changed since the seal, as attested by the holder of the seal key
  (anyone with the public key can check the signature, `veltrix evidence seal-check`);
- a seal cannot be removed or rewritten in the middle of the chain without breaking it;
- the time in a seal is the local clock's. It is not a trusted timestamp: whoever holds the key
  could have sealed at another time. A timestamping authority (RFC 3161) is not used yet.

The private key is a file readable by its owner only, not encrypted: protect the data directory.
"""

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from veltrix_cli.errors import NotFoundError, StorageError, ValidationError
from veltrix_cli.paths import ensure_private_dir
from veltrix_cli.services import audit
from veltrix_cli.services.investigations import get_row
from veltrix_cli.storage.models import EvidenceRow, InvestigationRow, SealRow
from veltrix_cli.storage.sequences import next_number

FORMAT = "veltrix-seal/1"
ALGORITHM = "Ed25519"
KEY_FILE = "seal-ed25519.pem"
MAX_EXPORT_BYTES = 20_000_000
_REF = re.compile(r"^(?:S-)?(\d{1,9})$", re.IGNORECASE)


def canonical(data: dict[str, Any]) -> bytes:
    """The exact bytes that are hashed and signed: sorted keys, no spaces, UTF-8."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(key: Ed25519PublicKey) -> str:
    return _sha256(_raw_public(key))


def public_pem(key: Ed25519PublicKey) -> str:
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


# -- the key ------------------------------------------------------------------------------------


def key_path(keys_dir: Path) -> Path:
    return keys_dir / KEY_FILE


def load_key(keys_dir: Path, *, create: bool) -> Ed25519PrivateKey | None:
    """The seal key; created on first use (owner-only file in an owner-only folder)."""
    path = key_path(keys_dir)
    if path.exists():
        try:
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        except (OSError, ValueError) as exc:
            raise StorageError("cannot read the seal key {path}", path=path) from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise StorageError("the seal key {path} is not an Ed25519 key", path=path)
        return key
    if not create:
        return None
    ensure_private_dir(keys_dir)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(pem)
    except OSError as exc:
        raise StorageError("cannot write the seal key {path}: {details}", path=path, details=exc.strerror) from exc
    return key


# -- sealing ------------------------------------------------------------------------------------


def _items(session: Session, investigation_id: str) -> list[dict[str, Any]]:
    rows = session.scalars(
        select(EvidenceRow).where(EvidenceRow.investigation_id == investigation_id).order_by(EvidenceRow.number)
    )
    return [
        {
            "ref": row.ref,
            "kind": row.kind,
            "locator": row.locator,
            "retrieved_at": row.retrieved_at.isoformat(),
            "sha256": row.sha256,
            "original_sha256": row.original_sha256,
            "redacted": row.redacted,
            "size": row.size,
        }
        for row in rows
    ]


def _last(session: Session, investigation_id: str) -> SealRow | None:
    return session.scalar(
        select(SealRow).where(SealRow.investigation_id == investigation_id).order_by(SealRow.number.desc()).limit(1)
    )


@dataclass(frozen=True)
class Seal:
    ref: str
    investigation: str
    sealed_at: datetime
    reason: str
    items: int
    manifest_sha256: str
    previous_sha256: str | None
    key_fingerprint: str

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


def _model(row: SealRow, investigation: str) -> Seal:
    return Seal(
        row.ref,
        investigation,
        row.sealed_at,
        row.reason,
        row.items,
        row.manifest_sha256,
        row.previous_sha256,
        row.key_fingerprint,
    )


def seal(
    session: Session,
    keys_dir: Path,
    ref: str,
    *,
    reason: str = "manual",
    only_if_changed: bool = False,
    now: datetime | None = None,
) -> Seal | None:
    """Seal the current evidence of an investigation.

    None when it has no evidence yet, or, with `only_if_changed`, when the last seal already
    covers exactly the same evidence.
    """
    investigation = get_row(session, ref)
    items = _items(session, investigation.id)
    if not items:
        return None
    previous = _last(session, investigation.id)
    if only_if_changed and previous is not None and json.loads(previous.manifest).get("evidence") == items:
        return None
    key = load_key(keys_dir, create=True)
    if key is None:  # load_key creates it; kept for the type checker
        raise StorageError("cannot create the seal key in {path}", path=keys_dir)
    sealed_at = (now or datetime.now(UTC)).replace(microsecond=0)
    number = next_number(session, "seal")
    manifest = canonical(
        {
            "format": FORMAT,
            "seal": f"S-{number:04d}",
            "investigation": investigation.ref,
            "sealed_at": sealed_at.isoformat(),
            "reason": reason,
            "previous_sha256": previous.manifest_sha256 if previous else None,
            "evidence": items,
        }
    )
    row = SealRow(
        number=number,
        investigation_id=investigation.id,
        sealed_at=sealed_at,
        reason=reason,
        items=len(items),
        manifest=manifest.decode("utf-8"),
        manifest_sha256=_sha256(manifest),
        previous_sha256=previous.manifest_sha256 if previous else None,
        signature=base64.b64encode(key.sign(manifest)).decode("ascii"),
        key_fingerprint=fingerprint(key.public_key()),
    )
    session.add(row)
    session.flush()
    audit.record(
        session,
        "evidence.seal",
        object_ref=investigation.ref,
        details={"seal": row.ref, "items": row.items, "reason": reason, "manifest_sha256": row.manifest_sha256},
    )
    return _model(row, investigation.ref)


def list_seals(session: Session, ref: str) -> list[Seal]:
    investigation = get_row(session, ref)
    rows = session.scalars(select(SealRow).where(SealRow.investigation_id == investigation.id).order_by(SealRow.number))
    return [_model(row, investigation.ref) for row in rows]


def parse_ref(ref: str) -> int:
    match = _REF.match(ref.strip())
    if not match:
        raise ValidationError("'{ref}' is not a seal reference", hint="Expected S-0001 or 1.", ref=ref)
    return int(match.group(1))


def _get(session: Session, ref: str) -> SealRow:
    number = parse_ref(ref)
    row = session.scalar(select(SealRow).where(SealRow.number == number))
    if row is None:
        raise NotFoundError("seal {ref} does not exist", hint="List them with `veltrix evidence seals`.", ref=ref)
    return row


# -- checking -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class SealCheck:
    ref: str
    status: str  # ok | bad_signature | unknown_key | altered | broken_chain | evidence_changed
    detail: str | None = None

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


def _signature_ok(public: Ed25519PublicKey, manifest: bytes, signature: str) -> bool:
    try:
        public.verify(base64.b64decode(signature, validate=True), manifest)
    except (InvalidSignature, ValueError):
        return False
    return True


def _check_one(
    row: SealRow, public: Ed25519PublicKey | None, previous: SealRow | None, current: dict[str, str]
) -> SealCheck:
    manifest = row.manifest.encode("utf-8")
    if _sha256(manifest) != row.manifest_sha256:
        return SealCheck(row.ref, "altered", "the manifest no longer matches its hash")
    if public is None or fingerprint(public) != row.key_fingerprint:
        return SealCheck(row.ref, "unknown_key", "it was signed by another key than the local seal key")
    if not _signature_ok(public, manifest, row.signature):
        return SealCheck(row.ref, "bad_signature", "the signature does not match the manifest")
    expected = previous.manifest_sha256 if previous else None
    if row.previous_sha256 != expected or json.loads(manifest).get("previous_sha256") != expected:
        return SealCheck(row.ref, "broken_chain", "the previous seal is missing or was changed")
    changed = [
        item["ref"] for item in json.loads(manifest).get("evidence", []) if current.get(item["ref"]) != item["sha256"]
    ]
    if changed:
        return SealCheck(row.ref, "evidence_changed", ", ".join(changed[:10]) + (" …" if len(changed) > 10 else ""))
    return SealCheck(row.ref, "ok")


def check(session: Session, keys_dir: Path, investigation: InvestigationRow) -> list[SealCheck]:
    """Check every seal of an investigation: hash, key, signature, chain, evidence still the same."""
    rows = list(
        session.scalars(select(SealRow).where(SealRow.investigation_id == investigation.id).order_by(SealRow.number))
    )
    if not rows:
        return []
    key = load_key(keys_dir, create=False)
    public = key.public_key() if key else None
    current = {
        row.ref: row.sha256
        for row in session.scalars(select(EvidenceRow).where(EvidenceRow.investigation_id == investigation.id))
    }
    results = []
    previous: SealRow | None = None
    for row in rows:
        results.append(_check_one(row, public, previous, current))
        previous = row
    return results


# -- export and offline check -------------------------------------------------------------------


def export_document(session: Session, keys_dir: Path, ref: str) -> tuple[str, dict[str, Any]]:
    """A self-contained JSON document: the manifest, its signature and the public key."""
    row = _get(session, ref)
    key = load_key(keys_dir, create=False)
    if key is None or fingerprint(key.public_key()) != row.key_fingerprint:
        raise StorageError("the key that signed {ref} is not the local seal key", ref=row.ref)
    document = {
        "format": FORMAT,
        "algorithm": ALGORITHM,
        "manifest": row.manifest,
        "manifest_sha256": row.manifest_sha256,
        "signature": row.signature,
        "public_key": public_pem(key.public_key()),
        "key_fingerprint": row.key_fingerprint,
    }
    audit.record(session, "evidence.seal_export", object_ref=row.ref, details={"manifest_sha256": row.manifest_sha256})
    return row.ref, document


@dataclass(frozen=True)
class OfflineCheck:
    valid: bool
    reason: str | None
    seal: str | None
    investigation: str | None
    sealed_at: str | None
    items: int
    key_fingerprint: str | None

    def as_dict(self) -> dict[str, object]:
        return self.__dict__.copy()


def _parse(raw: bytes) -> tuple[dict[str, Any], bytes, Ed25519PublicKey, dict[str, Any]] | None:
    """The document, the manifest bytes, the public key and the manifest content; None if unusable."""
    if len(raw) > MAX_EXPORT_BYTES:
        return None
    try:
        document = json.loads(raw)
        manifest = str(document["manifest"]).encode("utf-8")
        public = serialization.load_pem_public_key(str(document["public_key"]).encode("ascii"))
        content = json.loads(manifest)
    except (ValueError, KeyError, TypeError, UnicodeError):
        return None
    if not isinstance(public, Ed25519PublicKey) or not isinstance(content, dict):
        return None
    return document, manifest, public, content


def document_of(raw: bytes) -> dict[str, Any] | None:
    parsed = _parse(raw)
    return parsed[0] if parsed else None


def manifest_of(raw: bytes) -> bytes:
    parsed = _parse(raw)
    return parsed[1] if parsed else b""


def check_document(raw: bytes) -> OfflineCheck:
    """Check an exported seal on its own: hash and signature by the embedded public key.

    A valid result means "signed by the key with this fingerprint": compare the fingerprint with
    the one the analyst published before trusting it.
    """
    parsed = _parse(raw)
    if parsed is None:
        return OfflineCheck(False, "not a VELTRIX seal document", None, None, None, 0, None)
    document, manifest, public, content = parsed
    items = content.get("evidence")
    meta = (
        str(content.get("seal")),
        str(content.get("investigation")),
        str(content.get("sealed_at")),
        len(items) if isinstance(items, list) else 0,
        fingerprint(public),
    )
    if content.get("format") != FORMAT:
        reason: str | None = "unknown seal format"
    elif document.get("manifest_sha256") not in (None, _sha256(manifest)):
        reason = "the manifest no longer matches its hash"
    elif not _signature_ok(public, manifest, str(document.get("signature", ""))):
        reason = "the signature does not match the manifest"
    else:
        reason = None
    return OfflineCheck(reason is None, reason, *meta)
