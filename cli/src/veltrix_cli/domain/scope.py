"""Authorized scope of an investigation: who, why, which targets, until when, which methods.

Two collection methods exist:

- passive (always authorized): third-party public sources (DNS, RDAP, certificate logs); the
  target's own servers are never contacted, except through the DNS.
- direct (authorized only when the scope says so): ordinary requests to the target's public
  services, as any visitor makes them: one HTTPS page request, one TLS handshake. No scanning,
  no brute force, no exploitation: those active methods do not exist in VELTRIX.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from enum import StrEnum

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import ValidationError

MAX_TARGETS = 200


class Method(StrEnum):
    PASSIVE = "passive"
    DIRECT = "direct"


ALLOWED_METHODS = (frozenset({Method.PASSIVE}), frozenset({Method.PASSIVE, Method.DIRECT}))


@dataclass(frozen=True)
class Scope:
    owner: str
    purpose: str
    expires_at: datetime
    targets: tuple[Target, ...]
    methods: frozenset[Method] = field(default_factory=lambda: frozenset({Method.PASSIVE}))

    def __post_init__(self) -> None:
        if not self.owner.strip():
            raise ValidationError("the scope needs an owner")
        if len(self.purpose.strip()) < 10:
            raise ValidationError("the purpose must explain the investigation (10 characters at least)")
        if not self.targets:
            raise ValidationError("the scope needs at least one target")
        if any(t.type is TargetType.FILE for t in self.targets):
            raise ValidationError(
                "files are not scope targets", hint="Add them to an investigation with `veltrix file add`."
            )
        if len(self.targets) > MAX_TARGETS:
            raise ValidationError("a scope holds {count} targets at most", count=MAX_TARGETS)
        if self.expires_at.tzinfo is None:
            raise ValidationError("the expiry date needs a time zone")

    def expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(UTC)) >= self.expires_at

    def allows_method(self, method: str) -> bool:
        return method in {m.value for m in self.methods}

    def allows_host(self, host: str) -> bool:
        """Whether a network host (name or address) is one of the scope's targets."""
        try:
            return self.allows(Target(TargetType.IP, ipaddress.ip_address(host).compressed))
        except ValueError:
            return self.allows(Target(TargetType.DOMAIN, host.lower().rstrip(".")))

    def allows(self, target: Target) -> bool:
        """Whether `target` is inside the scope. Wildcards (*.example.org) cover subdomains."""
        return any(_covers(entry, target) for entry in self.targets)


def _domain_covers(pattern: str, name: str) -> bool:
    if pattern.startswith("*."):
        base = pattern[2:]
        return name == base or name.endswith("." + base)
    return name == pattern


def _covers(entry: Target, target: Target) -> bool:
    if entry == target:
        return True
    if entry.type is TargetType.DOMAIN:
        if target.type is TargetType.DOMAIN:
            return _domain_covers(entry.value, target.value)
        if target.type is TargetType.EMAIL:
            return _domain_covers(entry.value, target.value.rpartition("@")[2])
    if entry.type is TargetType.CIDR and target.type is TargetType.IP:
        return ipaddress.ip_address(target.value) in ipaddress.ip_network(entry.value)
    return False


MAX_DURATION = timedelta(days=366)
_DURATION = re.compile(r"^(\d{1,4})([hdw])$")
_UNITS = {"h": "hours", "d": "days", "w": "weeks"}


def parse_since(text: str, now: datetime | None = None) -> datetime:
    """Read the start of a period: `2h`, `7d`, `2w` ago, a date (`2026-12-01`, start of that day UTC)
    or an ISO date-time. Used by the `--since` filters of the list commands."""
    now = now or datetime.now(UTC)
    raw = text.strip().lower()
    if match := _DURATION.match(raw):
        return now - timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})
    try:
        moment = (
            datetime.combine(date.fromisoformat(raw), time(0, 0), UTC)
            if len(raw) == 10
            else datetime.fromisoformat(text.strip())
        )
    except ValueError:
        raise ValidationError(
            "'{text}' is not a date or a duration",
            hint="Use a duration (2h, 7d, 2w) or a date (2026-12-01).",
            text=text,
        ) from None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def parse_expiry(text: str, now: datetime | None = None) -> datetime:
    """Read `30d`, `12h`, `2w`, a date (`2027-01-31`, end of that day UTC) or an ISO date-time.

    An authorization must end: dates in the past, or more than a year ahead, are refused.
    """
    now = now or datetime.now(UTC)
    raw = text.strip().lower()
    if match := _DURATION.match(raw):
        expires = now + timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})
    else:
        try:
            if len(raw) == 10:
                expires = datetime.combine(date.fromisoformat(raw), time(23, 59, 59), UTC)
            else:
                expires = datetime.fromisoformat(text.strip())
        except ValueError:
            raise ValidationError(
                "'{text}' is not an expiry", hint="Use a duration (30d, 12h, 2w) or a date (2027-01-31).", text=text
            ) from None
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
    if expires <= now:
        raise ValidationError("the expiry must be in the future")
    if expires - now > MAX_DURATION:
        raise ValidationError("an authorization lasts one year at most")
    return expires
