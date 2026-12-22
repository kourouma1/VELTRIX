import pytest

from fakes import FakeDns, FakeHttp, context
from veltrix_cli.domain.targets import parse_target
from veltrix_cli.errors import NetworkError, ValidationError
from veltrix_cli.net import DnsAnswer
from veltrix_cli.plugins.base import HealthStatus
from veltrix_cli.plugins.builtin.dns_records import DnsRecordsPlugin
from veltrix_cli.plugins.builtin.email_auth import EmailAuthPlugin
from veltrix_cli.plugins.builtin.rdap import RdapDomainPlugin, RdapIpPlugin
from veltrix_cli.plugins.builtin.reverse_dns import ReverseDnsPlugin

DOMAIN = parse_target("example.org")


def test_dns_records() -> None:
    dns = FakeDns(
        {
            ("example.org", "A"): DnsAnswer(("192.0.2.10",), 300),
            ("example.org", "MX"): DnsAnswer(("10 mail.example.org.",), 3600),
            ("example.org", "TXT"): DnsAnswer(('"v=spf1 -all"', '"\x1b]0;pwned\x07evil"'), 60),
        }
    )
    found = DnsRecordsPlugin().execute(DOMAIN, context(dns=dns))
    assert {(o.type, o.value) for o in found} == {
        ("dns.a", "192.0.2.10"),
        ("dns.mx", "10 mail.example.org."),
        ("dns.txt", '"v=spf1 -all"'),
        ("dns.txt", '"evil"'),  # terminal escape removed
    }
    a = next(o for o in found if o.type == "dns.a")
    assert a.source == "dns" and a.confidence == 0.9 and a.confidence_reason
    assert a.valid_until is not None and (a.valid_until - a.collected_at).total_seconds() == 300
    assert "resolvers" not in a.extra  # the analyst's resolver is not recorded


def test_dns_nxdomain_stops() -> None:
    dns = FakeDns(missing={"example.org"})
    found = DnsRecordsPlugin().execute(DOMAIN, context(dns=dns))
    assert [(o.type, o.value) for o in found] == [("dns.nxdomain", "example.org")]
    assert len(dns.asked) == 1


def test_wildcards_are_refused() -> None:
    with pytest.raises(ValidationError):
        DnsRecordsPlugin().validate(parse_target("*.example.org"), context(dns=FakeDns()))


def test_reverse_dns() -> None:
    dns = FakeDns({("7.100.51.198.in-addr.arpa.", "PTR"): DnsAnswer(("host.example.net.",), 600)})
    found = ReverseDnsPlugin().execute(parse_target("198.51.100.7"), context(dns=dns))
    assert [(o.type, o.value) for o in found] == [("dns.ptr", "host.example.net.")]


def test_email_auth_reports_absence() -> None:
    dns = FakeDns(
        {
            ("example.net", "MX"): DnsAnswer(("0 .",), 300),
            ("example.net", "TXT"): DnsAnswer(('"v=spf1 " "include:_spf.example.net -all"', '"other"'), 300),
        }
    )
    found = EmailAuthPlugin().execute(parse_target("analyst@example.net"), context(dns=dns))
    by_type = {o.type: o for o in found}
    assert by_type["email.spf"].value == "v=spf1 include:_spf.example.net -all"
    assert by_type["email.dmarc"].value == "absent"
    assert by_type["email.dmarc"].confidence == 0.6
    assert ("_dmarc.example.net", "TXT") in dns.asked
    assert all(name.endswith("example.net") for name, _ in dns.asked)


BOOT_DNS = (200, {"services": [[["org", "net"], ["http://rdap.example/", "https://rdap.example/"]]]})
BOOT_V4 = (
    200,
    {
        "services": [
            [["198.0.0.0/8"], ["https://rdap-wide.example/"]],
            [["198.51.100.0/24"], ["https://rdap-narrow.example/"]],
        ]
    },
)
DOMAIN_RDAP = {
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-31T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-08-30T04:00:00Z"},
        {"eventAction": "transfer", "eventDate": "2020-01-01T00:00:00Z"},
    ],
    "status": ["client transfer prohibited"],
    "nameservers": [{"ldhName": "NS1.EXAMPLE.NET."}],
    "secureDNS": {"delegationSigned": True},
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]]],
        },
        {
            "roles": ["registrant"],
            "vcardArray": [
                "vcard",
                [["fn", {}, "text", "Jane Private Person"], ["email", {}, "text", "jane@example.net"]],
            ],
        },
    ],
}


def test_rdap_domain_keeps_registration_facts_only(tmp_path) -> None:  # type: ignore[no-untyped-def]
    http = FakeHttp(
        {
            "https://data.iana.org/rdap/dns.json": BOOT_DNS,
            "https://rdap.example/domain/example.org": (200, DOMAIN_RDAP),
        }
    )
    ctx = context(http=http)
    ctx = type(ctx)(**{**ctx.__dict__, "cache_dir": tmp_path})
    found = RdapDomainPlugin().execute(DOMAIN, ctx)
    pairs = {(o.type, o.value) for o in found}
    assert ("rdap.created", "1995-08-31T04:00:00Z") in pairs
    assert ("rdap.expires", "2027-08-30T04:00:00Z") in pairs
    assert ("rdap.registrar", "Example Registrar") in pairs
    assert ("rdap.nameserver", "ns1.example.net") in pairs
    assert ("rdap.dnssec", "signed") in pairs
    assert not any("Jane" in v or "jane@" in v for _, v in pairs)  # registrant contact skipped
    assert all(o.source_url == "https://rdap.example/domain/example.org" for o in found)
    # The bootstrap is cached: a second run does not download it again.
    RdapDomainPlugin().execute(DOMAIN, ctx)
    assert http.asked.count("https://data.iana.org/rdap/dns.json") == 1
    assert (tmp_path / "bootstrap-dns.json").stat().st_mode & 0o077 == 0


def test_rdap_not_found_and_unknown_tld() -> None:
    http = FakeHttp(
        {"https://data.iana.org/rdap/dns.json": BOOT_DNS, "https://rdap.example/domain/example.org": (404, None)}
    )
    assert RdapDomainPlugin().execute(DOMAIN, context(http=http)) == []
    with pytest.raises(NetworkError):
        RdapDomainPlugin().execute(parse_target("example.test"), context(http=http))


def test_rdap_ip_uses_the_most_specific_service() -> None:
    http = FakeHttp(
        {
            "https://data.iana.org/rdap/ipv4.json": BOOT_V4,
            "https://rdap-narrow.example/ip/198.51.100.7": (
                200,
                {"name": "TEST-NET-2", "country": "ZZ", "startAddress": "198.51.100.0", "endAddress": "198.51.100.255"},
            ),
        }
    )
    found = RdapIpPlugin().execute(parse_target("198.51.100.7"), context(http=http))
    assert {(o.type, o.value) for o in found} >= {
        ("rdap.network_name", "TEST-NET-2"),
        ("rdap.network_range", "198.51.100.0 - 198.51.100.255"),
    }


def test_health_checks() -> None:
    assert DnsRecordsPlugin().health_check(context(dns=FakeDns())).status is HealthStatus.OK
    assert DnsRecordsPlugin().health_check(context(dns=FakeDns(nameservers=()))).status is HealthStatus.UNAVAILABLE
    http = FakeHttp({"https://data.iana.org/rdap/dns.json": (503, None)})
    assert RdapDomainPlugin().health_check(context(http=http)).status is HealthStatus.UNAVAILABLE
