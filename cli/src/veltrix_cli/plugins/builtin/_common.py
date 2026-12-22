"""Helpers shared by the built-in plugins."""

from datetime import UTC, datetime, timedelta

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import ValidationError
from veltrix_cli.plugins.base import Observation
from veltrix_cli.sanitize import clean_text

HIGH, MEDIUM, LOW = 0.9, 0.6, 0.3
DNS_REASON = "Direct answer from the configured DNS resolver; answers can differ between resolvers and over time."


def now() -> datetime:
    return datetime.now(UTC)


def concrete(target: Target, *types: TargetType) -> None:
    """Refuse wildcards and unsupported types: plugins work on one concrete value."""
    if target.type not in types:
        raise ValidationError(f"{target.type.value} targets are not supported")
    if target.value.startswith("*."):
        raise ValidationError("a wildcard covers names, it cannot be collected; give a concrete name")


def dns_observation(kind: str, value: str, ttl: int | None, collected: datetime) -> Observation:
    """A DNS answer. The resolver's address is not kept: it describes the analyst, not the target."""
    return Observation(
        type=kind,
        value=clean_text(value),
        source="dns",
        source_url=None,
        collected_at=collected,
        confidence=HIGH,
        confidence_reason=DNS_REASON,
        valid_until=collected + timedelta(seconds=ttl) if ttl is not None else None,
        extra={"ttl": ttl},
    )
