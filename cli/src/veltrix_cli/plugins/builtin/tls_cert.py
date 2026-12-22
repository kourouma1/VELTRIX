"""The TLS certificate a site presents, from one handshake on port 443.

This plugin contacts the target directly: it opens a TLS handshake, as any browser does, reads
the certificate and closes without sending a request. It runs only when the investigation's
scope authorizes direct contact, and only towards hosts of the scope.

The certificate is kept as evidence (DER): its SHA-256 is the certificate's own fingerprint.
Whether it is trusted is decided by this computer's certificate store: another store, or the
same one another day, may decide differently.
"""

from datetime import datetime
from typing import ClassVar

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from veltrix_cli.domain.targets import Target, TargetType, normalize_domain
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.net import TlsInfo
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import HIGH, MEDIUM, concrete, now
from veltrix_cli.sanitize import clean_text
from veltrix_cli.services.evidence import tls_locator

MAX_NAMES = 100
SOURCE = "tls"
SEEN_REASON = "Presented by the server during one TLS handshake; a server can present other certificates."
TRUST_REASON = "Checked against this computer's certificate store; another store may decide differently."


def _name(value: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    attributes = value.get_attributes_for_oid(oid)
    return clean_text(str(attributes[0].value), limit=200) if attributes else None


def _key(certificate: x509.Certificate) -> str:
    key = certificate.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.curve.name}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    return key.__class__.__name__


def _names(certificate: x509.Certificate) -> tuple[list[str], int]:
    """DNS names of the certificate (cut to MAX_NAMES) and the count of IP addresses it covers."""
    try:
        extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return [], 0
    names: list[str] = []
    for raw in extension.get_values_for_type(x509.DNSName):
        wildcard = raw.startswith("*.")
        try:
            name = normalize_domain(raw[2:] if wildcard else raw)
        except ValidationError:
            continue
        names.append(("*." + name) if wildcard else name)
    return sorted(set(names))[:MAX_NAMES], len(extension.get_values_for_type(x509.IPAddress))


def analyse(info: TlsInfo, at: datetime) -> list[Observation]:
    """Observations from one handshake. Pure: no network, testable on synthetic certificates."""
    try:
        certificate = x509.load_der_x509_certificate(info.certificate)
    except ValueError as exc:
        raise NetworkError(f"{info.host} presented a certificate that cannot be read") from exc
    locator = tls_locator(info.host)
    not_after = certificate.not_valid_after_utc
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
    issuer = _name(certificate.issuer, NameOID.ORGANIZATION_NAME) or _name(certificate.issuer, NameOID.COMMON_NAME)
    names, addresses = _names(certificate)

    def seen(
        kind: str,
        value: str,
        extra: dict[str, object],
        *,
        confidence: float = HIGH,
        reason: str = SEEN_REASON,
        valid_until: datetime | None = None,
    ) -> Observation:
        return Observation(
            type=kind,
            value=value,
            source=SOURCE,
            source_url=None,
            collected_at=at,
            method="direct",
            confidence=confidence,
            confidence_reason=reason,
            valid_until=valid_until,
            extra={"evidence_locator": locator, **extra},
        )

    signature = certificate.signature_hash_algorithm
    out = [
        seen(
            "tls.certificate",
            fingerprint,
            {
                "subject": _name(certificate.subject, NameOID.COMMON_NAME),
                "issuer": issuer,
                "serial": format(certificate.serial_number, "x"),
                "not_before": certificate.not_valid_before_utc.isoformat(),
                "not_after": not_after.isoformat(),
                "days_left": (not_after - at).days,
                "key": _key(certificate),
                "signature": signature.name if signature else None,
                "self_issued": certificate.issuer == certificate.subject,
                "names": len(names),
                "ip_addresses": addresses,
            },
            valid_until=not_after,
        ),
        seen(
            "tls.trust",
            "trusted" if info.trusted else "untrusted",
            {"reason": clean_text(info.verify_error, limit=200) if info.verify_error else None},
            confidence=MEDIUM,
            reason=TRUST_REASON,
        ),
    ]
    if info.protocol:
        out.append(seen("tls.protocol", info.protocol, {"cipher": info.cipher}))
    if issuer:
        out.append(seen("tls.issuer", issuer, {}))
    out += [seen("tls.san", name, {}, valid_until=not_after) for name in names]
    return out


class TlsCertPlugin(Plugin):
    name: ClassVar[str] = "tls-cert"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = (
        "Certificate presented on port 443: names, issuer, validity, key, trust; one handshake."
    )
    author: ClassVar[str] = "VELTRIX OSINT"
    module: ClassVar[str] = "domain"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN})
    method: ClassVar[str] = "direct"

    def validate(self, target: Target, context: PluginContext) -> None:
        concrete(target, TargetType.DOMAIN)

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        return analyse(context.require_tls().probe(target.value), now())

    def health_check(self, context: PluginContext) -> Health:
        # Checking would mean contacting a target: nothing is sent outside an investigation.
        return Health(HealthStatus.OK, "no third-party source; contacts in-scope targets only, during collection")
