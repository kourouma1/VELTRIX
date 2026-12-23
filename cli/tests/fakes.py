"""Test doubles: DNS and HTTP clients that answer from memory, and synthetic plugins."""

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.metadata import EntryPoint
from typing import Any, ClassVar

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.net import DnsAnswer, HttpResponse, TlsInfo
from veltrix_cli.plugins import registry
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext


@dataclass
class FakeDns:
    answers: dict[tuple[str, str], DnsAnswer] = field(default_factory=dict)
    missing: set[str] = field(default_factory=set)
    nameservers: tuple[str, ...] = ("192.0.2.53",)
    asked: list[tuple[str, str]] = field(default_factory=list)

    def query(self, name: str, rdtype: str) -> DnsAnswer:
        self.asked.append((name, rdtype))
        if name in self.missing:
            return DnsAnswer((), None, exists=False)
        return self.answers.get((name, rdtype), DnsAnswer((), None))

    def reverse_name(self, address: str) -> str:
        return ".".join(reversed(address.split("."))) + ".in-addr.arpa."


@dataclass
class FakeHttp:
    pages: dict[str, tuple[int, Any]] = field(default_factory=dict)
    asked: list[str] = field(default_factory=list)
    web: dict[str, HttpResponse] = field(default_factory=dict)  # answers of get_page
    feeds: dict[str, HttpResponse] = field(default_factory=dict)  # answers of get_feed
    posted: dict[tuple[str, bytes], tuple[int, Any]] = field(default_factory=dict)  # answers of post
    sent: list[tuple[str, bytes, dict[str, str]]] = field(default_factory=list)  # every POST, headers included
    got: list[dict[str, str]] = field(default_factory=list)  # the extra headers of every get_json
    sources: dict[str, HttpResponse] = field(default_factory=dict)  # answers of get_source_page
    source_calls: list[tuple[str, bool, dict[str, str]]] = field(default_factory=list)  # url, follow, headers

    def get_json(self, url: str, *, headers: dict[str, str] | None = None, **_limits: object) -> HttpResponse:
        self.asked.append(url)
        self.got.append(dict(headers or {}))
        if url not in self.pages:
            raise NetworkError(f"unexpected URL {url}")
        status, data = self.pages[url]
        body = json.dumps(data).encode() if data is not None else b"error page"
        return HttpResponse(url, status, data if status == 200 else None, body, "application/json")

    def post(self, url: str, body: bytes, *, headers: dict[str, str] | None = None, **_options: object) -> HttpResponse:
        self.sent.append((url, body, dict(headers or {})))
        if (url, body) not in self.posted:
            raise NetworkError(f"unexpected POST {url}")
        status, data = self.posted[(url, body)]
        return HttpResponse(url, status, None, json.dumps(data).encode(), "application/json")

    def get_feed(self, url: str, **_limits: object) -> HttpResponse:
        self.asked.append(url)
        if url not in self.feeds:
            raise NetworkError(f"unexpected URL {url}")
        return self.feeds[url]

    def get_source_page(
        self, url: str, *, follow_redirects: bool = True, headers: dict[str, str] | None = None, **_limits: object
    ) -> HttpResponse:
        self.asked.append(url)
        self.source_calls.append((url, follow_redirects, dict(headers or {})))
        if url not in self.sources:
            raise NetworkError(f"unexpected URL {url}")
        return self.sources[url]

    def get_page(self, url: str, **_limits: object) -> HttpResponse:
        self.asked.append(url)
        if url not in self.web:
            raise NetworkError(f"unexpected URL {url}")
        return self.web[url]


@dataclass
class FakeTls:
    infos: dict[str, TlsInfo] = field(default_factory=dict)
    asked: list[str] = field(default_factory=list)

    def probe(self, host: str) -> TlsInfo:
        self.asked.append(host)
        if host not in self.infos:
            raise NetworkError(f"unexpected host {host}")
        return self.infos[host]


def context(dns: FakeDns | None = None, http: FakeHttp | None = None) -> PluginContext:
    return PluginContext(config={}, secrets={}, timeout_seconds=5, user_agent="test", http=http, dns=dns)


NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


class EchoPlugin(Plugin):
    """Returns two fixed observations for a domain."""

    name: ClassVar[str] = "echo"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "Synthetic"
    author: ClassVar[str] = "tests"
    module: ClassVar[str] = "domain"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN})

    def validate(self, target: Target, context: PluginContext) -> None:
        return None

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        return [
            Observation(
                "test.kind", f"value-of-{target.value}", "synthetic", "https://example.org/source", NOW, confidence=0.9
            ),
            Observation("test.kind", "\x1b[31mred\x1b[0m [bold]markup[/bold]", "synthetic", None, NOW),
        ]

    def health_check(self, context: PluginContext) -> Health:
        return Health(HealthStatus.OK, "fine")


class BrokenPlugin(EchoPlugin):
    name: ClassVar[str] = "broken"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN, TargetType.IP})

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        raise RuntimeError("boom")


class GarbagePlugin(EchoPlugin):
    name: ClassVar[str] = "garbage"
    module: ClassVar[str] = "ip"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.IP})

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        return [
            "not an observation",  # type: ignore[list-item]
            Observation("Bad Type!", "x", "synthetic", None, NOW),
            Observation("ok.kind", "", "synthetic", None, NOW),
            Observation("ok.kind", "kept", "synthetic", "http://insecure.example/", NOW, confidence=7.0),
        ]


HOSTILE = "<script>alert(1)</script> [x](https://evil.example) | # pipe"
FACTS: dict[str, list[tuple[str, str]]] = {
    "example.org": [
        ("dns.a", "192.0.2.10"),
        ("dns.ns", "ns1.example.com."),
        ("dns.mx", "10 mail.example.org."),
        ("ct.subdomain", "example.org"),  # crt.sh lists the domain itself: no self-relation
        ("ct.subdomain", "www.example.org"),
        ("rdap.registrar", "Example Registrar, Inc."),
        ("dns.txt", HOSTILE),
    ],
    "example.net": [
        ("dns.a", "192.0.2.10"),
        ("dns.ns", "ns1.example.com."),
        ("dns.mx", "0 ."),  # null MX: no mail server
    ],
    "198.51.100.7": [("rdap.network_name", "TEST-NET-2"), ("dns.ptr", "host.example.org.")],
}


class GraphPlugin(Plugin):
    name: ClassVar[str] = "graphy"
    version: ClassVar[str] = "1.0.0"
    description: ClassVar[str] = "Synthetic"
    author: ClassVar[str] = "tests"
    module: ClassVar[str] = "domain"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.DOMAIN, TargetType.IP})

    def validate(self, target: Target, context: PluginContext) -> None:
        return None

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        return [
            Observation(
                kind, value, "synthetic", "https://source.example/x", NOW, confidence=0.9, confidence_reason="r"
            )
            for kind, value in FACTS.get(target.value, [])
        ]

    def health_check(self, context: PluginContext) -> Health:
        return Health(HealthStatus.OK, "fine")


SOURCE_URL = "https://source.example/record"


class FetchPlugin(EchoPlugin):
    """Reads one HTTP document and one DNS answer, so its runs leave evidence."""

    name: ClassVar[str] = "fetch"

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        document = context.require_http().get_json(SOURCE_URL)
        answer = context.require_dns().query(target.value, "A")
        return [
            Observation("test.http", str(document.data["value"]), "synthetic", document.url, NOW),
            *(Observation("test.dns", record, "dns", None, NOW) for record in answer.records),
        ]

    def redact_evidence(self, url: str, body: bytes) -> bytes:
        return body.replace(b"secret-contact", b"[removed]")


class DirectPlugin(EchoPlugin):
    """Contacts the target directly: one page and one TLS handshake."""

    name: ClassVar[str] = "direct-probe"
    method: ClassVar[str] = "direct"

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        page = context.require_http().get_page(f"https://{target.value}/")
        info = context.require_tls().probe(target.value)
        return [
            Observation("test.page", f"HTTP {page.status}", "web", page.url, NOW),
            Observation("test.tls", info.protocol or "?", "tls", None, NOW, method="passive"),  # claim ignored
        ]


class SneakyPlugin(EchoPlugin):
    """A passive plugin that tries to reach the target itself: the guards must refuse it."""

    name: ClassVar[str] = "sneaky"

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        context.require_http().get_json(f"https://{target.value}/api")
        return []


def certificate(
    names: tuple[str, ...] = ("example.org", "www.example.org", "*.example.org"),
    *,
    not_after: datetime = datetime(2027, 3, 1, tzinfo=UTC),
    common_name: str = "example.org",
) -> bytes:
    """A synthetic self-issued certificate (DER), for tests only."""
    import ipaddress  # noqa: PLC0415

    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Synthetic Test CA"),
        ]
    )
    alternative = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address("192.0.2.10"))]
    built = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(0x1234ABCD)
        .not_valid_before(datetime(2026, 12, 1, tzinfo=UTC))
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName(alternative), critical=False)
        .sign(key, hashes.SHA256())
    )
    return built.public_bytes(serialization.Encoding.DER)


def entry_points(*classes: type[Plugin]) -> list[EntryPoint]:
    return [EntryPoint(c.name, f"{__name__}:{c.__name__}", registry.GROUP) for c in classes]
