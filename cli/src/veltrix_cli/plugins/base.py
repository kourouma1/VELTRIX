"""Contract every collection plugin implements.

A plugin collects passively, for targets of the types it declares, within an investigation's
scope. Its output is untrusted data: the CLI validates it before storing anything.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from veltrix_cli.domain.targets import Target, TargetType

if TYPE_CHECKING:
    from veltrix_cli.net import HttpClient, Resolver, TlsProber


class HealthStatus(StrEnum):
    OK = "ok"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class Health:
    status: HealthStatus
    message: str = ""


@dataclass(frozen=True)
class Observation:
    """One observed fact, with its provenance. Never an inference."""

    type: str
    value: str
    source: str
    source_url: str | None
    collected_at: datetime
    method: str = "passive"
    # Coarse level (0.3 low, 0.6 medium, 0.9 high) with the reason: never a mathematical certainty.
    confidence: float | None = None
    confidence_reason: str | None = None
    valid_until: datetime | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LocalFile:
    """A file the analyst added to the investigation: untrusted bytes, already hash-checked."""

    name: str  # the original file name, without its folder
    media_type: str  # sniffed from the content, not from the name
    sha256: str
    content: bytes


@dataclass(frozen=True)
class PluginContext:
    """What a plugin may use: its configuration and secrets, the guarded network clients, its cache."""

    config: dict[str, Any]
    secrets: dict[str, str]
    timeout_seconds: float
    user_agent: str
    http: "HttpClient | None" = None
    dns: "Resolver | None" = None
    tls: "TlsProber | None" = None  # only given to direct plugins, for in-scope hosts
    file: LocalFile | None = None  # for file targets only; such runs get no network client
    cache_dir: Path | None = None  # private directory of this plugin only

    def require_http(self) -> "HttpClient":
        if self.http is None:
            raise RuntimeError("this plugin needs the HTTP client")
        return self.http

    def require_dns(self) -> "Resolver":
        if self.dns is None:
            raise RuntimeError("this plugin needs the DNS client")
        return self.dns

    def require_file(self) -> LocalFile:
        if self.file is None:
            raise RuntimeError("this plugin needs a file target")
        return self.file

    def require_tls(self) -> "TlsProber":
        if self.tls is None:
            raise RuntimeError("this plugin needs the TLS client")
        return self.tls


class Plugin(ABC):
    name: ClassVar[str]
    version: ClassVar[str]
    description: ClassVar[str]
    author: ClassVar[str]
    module: ClassVar[str]  # intelligence domain, see veltrix_cli.modules
    supported_targets: ClassVar[frozenset[TargetType]]
    required_configuration: ClassVar[tuple[str, ...]] = ()  # secret names the plugin needs
    # passive: third-party sources only. direct: ordinary requests to the target itself, run only
    # when the investigation's scope authorizes it. The CLI enforces it on every network call.
    # local: analysis of a file the analyst added (file targets only), with no network client.
    method: ClassVar[str] = "passive"
    media_types: ClassVar[tuple[str, ...]] = ()  # local plugins: the file types they read
    # Raw responses kept as evidence per run (at most 2000). Raise it only when each one is small.
    max_evidence_items: ClassVar[int] = 50
    # Seconds a run may spend (30 minutes at most): past it, every network call of the run fails.
    time_budget_seconds: ClassVar[float] = 300.0

    @abstractmethod
    def validate(self, target: Target, context: PluginContext) -> None:
        """Raise veltrix_cli.errors.ValidationError when the target or configuration is unusable."""

    @abstractmethod
    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        """Collect passively and return observed facts."""

    @abstractmethod
    def health_check(self, context: PluginContext) -> Health:
        """Tell whether the plugin can work now (configuration, source reachable)."""

    def redact_evidence(self, url: str, body: bytes) -> bytes:
        """Remove what must not be kept from a raw response before it is stored as evidence.

        By default nothing is removed. A plugin whose source returns personal data it does not
        use (RDAP contacts, for example) overrides this. The hash of the original is kept anyway.
        """
        return body
