from typing import Any

import pytest

from fakes import FakeHttp, context
from veltrix_cli.domain.targets import parse_target
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.plugins.base import HealthStatus
from veltrix_cli.plugins.builtin import ct
from veltrix_cli.plugins.builtin.ct import CtSubdomainsPlugin

DOMAIN = parse_target("example.org")
URL = "https://crt.sh/?q=%25.example.org&output=json"


def _cert(
    names: str, not_before: str = "2026-01-01T00:00:00", issuer: str = "C=US, O=Example CA, CN=R1"
) -> dict[str, Any]:
    return {"name_value": names, "not_before": not_before, "issuer_name": issuer}


def test_subdomains_are_filtered_and_counted() -> None:
    entries = [
        _cert("www.example.org\nexample.org", "2026-03-01T00:00:00"),
        _cert("WWW.Example.org.\n*.api.example.org", "2025-01-01T00:00:00"),
        _cert("hostmaster@example.org\nother.example.net\n192.0.2.1\nexample.org.evil.example\nbad_name.example.org"),
        _cert("mail.example.org", issuer="CN=Only Common Name"),
        _cert("api.example.org", issuer='C=US, O="Example, Inc.", CN="Example \\"Quoted\\" CA"'),
        "not a dict",
    ]
    found = CtSubdomainsPlugin().execute(DOMAIN, context(http=FakeHttp({URL: (200, entries)})))
    subs = {o.value: o for o in found if o.type == "ct.subdomain"}
    assert set(subs) == {"example.org", "www.example.org", "*.api.example.org", "api.example.org", "mail.example.org"}
    www = subs["www.example.org"]
    assert www.extra == {"certificates": 2, "first_seen": "2025-01-01T00:00:00", "last_seen": "2026-03-01T00:00:00"}
    assert www.source == "crt.sh" and www.source_url == URL and www.confidence == 0.6 and www.confidence_reason
    issuers = {o.value: o.extra["certificates"] for o in found if o.type == "ct.issuer"}
    assert issuers == {"Example CA": 3, "Only Common Name": 1, "Example, Inc.": 1}
    assert not any(o.type == "ct.truncated" for o in found)


def test_many_names_are_truncated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ct, "MAX_NAMES", 2)
    entries = [_cert(f"h{i}.example.org") for i in range(5)]
    found = CtSubdomainsPlugin().execute(DOMAIN, context(http=FakeHttp({URL: (200, entries)})))
    assert sum(o.type == "ct.subdomain" for o in found) == 2
    assert next(o for o in found if o.type == "ct.truncated").value == "5 names, first 2 kept"


def test_errors_and_refusals() -> None:
    with pytest.raises(NetworkError, match="HTTP 502"):
        CtSubdomainsPlugin().execute(DOMAIN, context(http=FakeHttp({URL: (502, None)})))
    with pytest.raises(NetworkError, match="unexpected"):
        CtSubdomainsPlugin().execute(DOMAIN, context(http=FakeHttp({URL: (200, {"error": "x"})})))
    with pytest.raises(ValidationError):
        CtSubdomainsPlugin().validate(parse_target("*.example.org"), context())


def test_issuer_names() -> None:
    assert ct._issuer({"issuer_name": 'CN="A, \\"B\\"", O='}) == 'A, "B"'
    assert ct._issuer({"issuer_name": "nothing useful"}) is None
    assert ct._issuer({}) is None


def test_health_check() -> None:
    health = "https://crt.sh/?q=example.org&output=json"
    assert CtSubdomainsPlugin().health_check(context(http=FakeHttp({health: (200, [])}))).status is HealthStatus.OK
    assert (
        CtSubdomainsPlugin().health_check(context(http=FakeHttp({health: (503, None)}))).status is HealthStatus.DEGRADED
    )
    assert CtSubdomainsPlugin().health_check(context(http=FakeHttp())).status is HealthStatus.UNAVAILABLE
