from datetime import UTC, datetime, timedelta

import pytest

from veltrix_cli.domain.scope import Scope, parse_expiry
from veltrix_cli.domain.targets import Target, TargetType, detect, normalize, parse_target
from veltrix_cli.errors import ValidationError

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("example.org", Target(TargetType.DOMAIN, "example.org")),
        ("EXAMPLE.ORG.", Target(TargetType.DOMAIN, "example.org")),
        ("domain:example.net", Target(TargetType.DOMAIN, "example.net")),
        ("203.0.113.17", Target(TargetType.IP, "203.0.113.17")),
        ("2001:db8::1", Target(TargetType.IP, "2001:db8::1")),
        ("203.0.113.0/24", Target(TargetType.CIDR, "203.0.113.0/24")),
        ("analyst@Example.NET", Target(TargetType.EMAIL, "analyst@example.net")),
        ("https://example.org/a?b=1", Target(TargetType.URL, "https://example.org/a?b=1")),
        ("username:j.doe", Target(TargetType.USERNAME, "j.doe")),
    ],
)
def test_parse_target(text: str, expected: Target) -> None:
    assert parse_target(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "10.0.0.1",
        "192.168.1.10",
        "127.0.0.1",
        "169.254.1.1",
        "::1",
        "fe80::1",
        "224.0.0.1",
        "10.0.0.0/8",
        "203.0.0.0/8",
        "printer.local",
        "intranet.corp",
        "localhost",
        "https://user:pass@example.org/",
        "ftp://example.org/",
        "not an email@",
        "jdoe",
    ],
)
def test_parse_target_refuses(text: str) -> None:
    with pytest.raises(ValidationError):
        parse_target(text)


def test_wildcards_only_where_allowed() -> None:
    assert normalize(TargetType.DOMAIN, "*.example.org") == "*.example.org"
    assert detect("jdoe") is None


def _scope(*targets: str) -> Scope:
    return Scope(
        owner="analyst",
        purpose="Engagement ENG-1, authorized",
        expires_at=NOW + timedelta(days=1),
        targets=tuple(parse_target(t) for t in targets),
    )


def test_scope_coverage() -> None:
    scope = _scope("*.example.org", "203.0.113.0/24", "example.net")
    assert scope.allows(parse_target("www.example.org"))
    assert scope.allows(parse_target("example.org"))
    assert scope.allows(parse_target("203.0.113.40"))
    assert scope.allows(parse_target("analyst@example.net"))
    assert not scope.allows(parse_target("www.example.net"))
    assert not scope.allows(parse_target("198.51.100.1"))
    assert not scope.allows(parse_target("example.com"))


def test_scope_rules() -> None:
    with pytest.raises(ValidationError):
        Scope(owner="a", purpose="short", expires_at=NOW, targets=(parse_target("example.org"),))
    with pytest.raises(ValidationError):
        Scope(owner="a", purpose="long enough purpose", expires_at=NOW, targets=())
    with pytest.raises(ValidationError):
        Scope(owner="", purpose="long enough purpose", expires_at=NOW, targets=(parse_target("example.org"),))
    with pytest.raises(ValidationError):
        Scope(
            owner="a",
            purpose="long enough purpose",
            expires_at=NOW.replace(tzinfo=None),
            targets=(parse_target("example.org"),),
        )
    assert _scope("example.org").expired(NOW + timedelta(days=2))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("30d", NOW + timedelta(days=30)),
        ("12h", NOW + timedelta(hours=12)),
        ("2w", NOW + timedelta(weeks=2)),
        ("2027-01-31", datetime(2027, 1, 31, 23, 59, 59, tzinfo=UTC)),
    ],
)
def test_parse_expiry(text: str, expected: datetime) -> None:
    assert parse_expiry(text, NOW) == expected


@pytest.mark.parametrize("text", ["0d", "2026-12-01", "400d", "tomorrow", "2028-01-01"])
def test_parse_expiry_refuses(text: str) -> None:
    with pytest.raises(ValidationError):
        parse_expiry(text, NOW)
