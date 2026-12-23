"""Targets an investigation may cover, and their validation.

Every value is normalized and checked before it can enter a scope: private, local and internal
targets are refused (they never identify anything public), documentation values (RFC 2606
domains, RFC 5737 / RFC 3849 addresses) are accepted for examples and tests.
"""

import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from veltrix_cli.errors import ValidationError


class TargetType(StrEnum):
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    EMAIL = "email"
    URL = "url"
    USERNAME = "username"
    FILE = "file"  # a file the analyst added to an investigation, named by its SHA-256


DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
LOCAL_SUFFIXES = ("local", "localhost", "internal", "intranet", "lan", "home", "corp", "home.arpa", "localdomain")
MIN_PREFIX = {4: 16, 6: 32}  # no scope wider than a /16 (IPv4) or a /32 (IPv6)

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_EMAIL_LOCAL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_USERNAME = re.compile(r"^[A-Za-z0-9._-]{2,64}$")


@dataclass(frozen=True)
class Target:
    type: TargetType
    value: str

    def __str__(self) -> str:
        return f"{self.type}:{self.value}"


def _is_documentation(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(address in network for network in DOCUMENTATION_NETWORKS if network.version == address.version)


def _public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if _is_documentation(address):
        return
    if not address.is_global or address.is_multicast:
        raise ValidationError(
            "{address} is not a public address",
            hint="Private, local and reserved addresses identify nothing public.",
            address=address,
        )


def normalize_domain(value: str, *, allow_wildcard: bool = False) -> str:
    name = value.strip().lower().rstrip(".")
    wildcard = allow_wildcard and name.startswith("*.")
    if wildcard:
        name = name[2:]
    try:
        ascii_name = name.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError("'{value}' is not a valid domain name", value=value) from exc
    labels = ascii_name.split(".")
    if (
        len(ascii_name) > 253
        or len(labels) < 2
        or not all(_LABEL.match(label) for label in labels)
        or not _TLD.match(labels[-1])
    ):
        raise ValidationError(
            "'{value}' is not a valid domain name", hint="Expected a name such as example.org.", value=value
        )
    if any(ascii_name == suffix or ascii_name.endswith("." + suffix) for suffix in LOCAL_SUFFIXES):
        raise ValidationError(
            "'{value}' is a local or internal name", hint="Only public names can be investigated.", value=value
        )
    return ("*." if wildcard else "") + ascii_name


def normalize(target_type: TargetType, value: str) -> str:  # noqa: PLR0911, PLR0912 (one branch per target type)
    raw = value.strip()
    if not raw:
        raise ValidationError("the target is empty")
    match target_type:
        case TargetType.DOMAIN:
            return normalize_domain(raw, allow_wildcard=True)
        case TargetType.IP:
            try:
                address = ipaddress.ip_address(raw)
            except ValueError as exc:
                raise ValidationError("'{value}' is not an IP address", value=value) from exc
            _public_address(address)
            return address.compressed
        case TargetType.CIDR:
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError as exc:
                raise ValidationError("'{value}' is not a network (CIDR)", value=value) from exc
            if network.prefixlen < MIN_PREFIX[network.version]:
                raise ValidationError(
                    "{network} is too wide",
                    hint="The widest accepted network is a /{prefix}.",
                    network=network,
                    prefix=MIN_PREFIX[network.version],
                )
            _public_address(network.network_address)
            _public_address(network.broadcast_address)
            return network.compressed
        case TargetType.EMAIL:
            local, sep, domain = raw.rpartition("@")
            if not sep or not _EMAIL_LOCAL.match(local) or ".." in local or len(raw) > 254:
                raise ValidationError("'{value}' is not a valid email address", value=value)
            return f"{local}@{normalize_domain(domain)}"
        case TargetType.URL:
            parts = urlsplit(raw)
            if parts.scheme not in ("http", "https"):
                raise ValidationError("'{value}': only http and https URLs are accepted", value=value)
            if parts.username or parts.password:
                raise ValidationError("'{value}': URLs with credentials are refused", value=value)
            host = parts.hostname or ""
            try:
                _public_address(ipaddress.ip_address(host))
            except ValueError:
                normalize_domain(host)
            return raw
        case TargetType.FILE:
            if not _SHA256.match(raw.lower()):
                raise ValidationError(
                    "'{value}' is not a file reference", hint="A file is named by its SHA-256 (64 hex).", value=value
                )
            return raw.lower()
        case TargetType.USERNAME:
            if not _USERNAME.match(raw):
                raise ValidationError(
                    "'{value}' is not a valid username",
                    hint="2 to 64 letters, digits, dots, dashes or underscores.",
                    value=value,
                )
            return raw


def parse_target(text: str) -> Target:
    """Parse `type:value` (for example `domain:example.org`), or detect the type from the value."""
    head, sep, tail = text.partition(":")
    if sep and head in TargetType._value2member_map_ and not text.lower().startswith(("http:", "https:")):
        target_type = TargetType(head)
        return Target(target_type, normalize(target_type, tail))
    detected = detect(text)
    if detected is None:
        raise ValidationError(
            "cannot tell the type of '{text}'", hint="Prefix it with its type, for example username:jdoe.", text=text
        )
    return Target(detected, normalize(detected, text))


def detect(value: str) -> TargetType | None:
    raw = value.strip()
    if raw.lower().startswith(("http://", "https://")):
        return TargetType.URL
    if "@" in raw:
        return TargetType.EMAIL
    if "/" in raw:
        return TargetType.CIDR
    try:
        ipaddress.ip_address(raw)
        return TargetType.IP
    except ValueError:
        pass
    if "." in raw:
        return TargetType.DOMAIN
    return None
