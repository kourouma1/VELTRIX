"""Contract every collection plugin implements.

A plugin collects passively, for targets of the types it declares, within an investigation's
scope. Its output is untrusted data: the CLI validates it before storing anything.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, ClassVar

from veltrix_cli.domain.targets import Target, TargetType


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
    confidence: float | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PluginContext:
    """What a plugin may use: its own configuration and secrets, a timeout. Nothing else."""

    config: dict[str, Any]
    secrets: dict[str, str]
    timeout_seconds: float
    user_agent: str


class Plugin(ABC):
    name: ClassVar[str]
    version: ClassVar[str]
    description: ClassVar[str]
    author: ClassVar[str]
    module: ClassVar[str]  # intelligence domain, see veltrix_cli.modules
    supported_targets: ClassVar[frozenset[TargetType]]
    required_configuration: ClassVar[tuple[str, ...]] = ()  # secret names the plugin needs

    @abstractmethod
    def validate(self, target: Target, context: PluginContext) -> None:
        """Raise veltrix_cli.errors.ValidationError when the target or configuration is unusable."""

    @abstractmethod
    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        """Collect passively and return observed facts."""

    @abstractmethod
    def health_check(self, context: PluginContext) -> Health:
        """Tell whether the plugin can work now (configuration, source reachable)."""
