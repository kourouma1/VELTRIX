"""Test doubles: DNS and HTTP clients that answer from memory, and synthetic plugins."""

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.metadata import EntryPoint
from typing import Any, ClassVar

from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import NetworkError
from veltrix_cli.net import DnsAnswer, HttpResponse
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

    def get_json(self, url: str, **_limits: object) -> HttpResponse:
        self.asked.append(url)
        if url not in self.pages:
            raise NetworkError(f"unexpected URL {url}")
        status, data = self.pages[url]
        body = json.dumps(data).encode() if data is not None else b"error page"
        return HttpResponse(url, status, data if status == 200 else None, body, "application/json")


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


def entry_points(*classes: type[Plugin]) -> list[EntryPoint]:
    return [EntryPoint(c.name, f"{__name__}:{c.__name__}", registry.GROUP) for c in classes]
