"""Discovery of plugins through the `veltrix.plugins` entry-point group."""

import logging
from dataclasses import dataclass, field
from importlib.metadata import EntryPoint, entry_points

from veltrix_cli.domain.targets import TargetType
from veltrix_cli.plugins.base import Plugin

GROUP = "veltrix.plugins"
log = logging.getLogger("veltrix.plugins")


@dataclass(frozen=True)
class PluginInfo:
    name: str
    version: str
    description: str
    author: str
    module: str
    supported_targets: tuple[str, ...]
    required_configuration: tuple[str, ...]
    enabled: bool
    method: str
    entry_point: str
    plugin_class: type[Plugin] | None = field(default=None, compare=False, repr=False)

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "version": self.version,
            "module": self.module,
            "enabled": self.enabled,
            "method": self.method,
            "supported_targets": list(self.supported_targets),
            "required_configuration": list(self.required_configuration),
            "description": self.description,
            "author": self.author,
            "entry_point": self.entry_point,
        }


@dataclass(frozen=True)
class LoadFailure:
    entry_point: str
    error: str


def _check(cls: object) -> type[Plugin]:
    if not isinstance(cls, type) or not issubclass(cls, Plugin):
        raise TypeError("does not implement veltrix_cli.plugins.base.Plugin")
    for attribute in ("name", "version", "description", "author", "module", "supported_targets"):
        if not getattr(cls, attribute, None):
            raise TypeError(f"missing attribute '{attribute}'")
    if cls.method not in ("passive", "direct", "local"):
        raise TypeError(f"unknown collection method '{cls.method}'")
    # A local plugin reads files only, and only local plugins read files: file runs get no network.
    reads_files = TargetType.FILE in cls.supported_targets
    if (cls.method == "local") != reads_files or (reads_files and set(cls.supported_targets) != {TargetType.FILE}):
        raise TypeError("local plugins must support file targets only, and only they can")
    if reads_files and not cls.media_types:
        raise TypeError("a local plugin must declare the media types it reads")
    return cls


def discover(disabled: list[str], points: list[EntryPoint] | None = None) -> tuple[list[PluginInfo], list[LoadFailure]]:
    """Load the declared plugins. A broken plugin is reported, never fatal."""
    found: list[PluginInfo] = []
    failures: list[LoadFailure] = []
    for point in points if points is not None else list(entry_points(group=GROUP)):
        try:
            cls = _check(point.load())
        except Exception as exc:  # a third-party plugin can fail in any way at import time
            log.warning("plugin %s failed to load: %s", point.name, exc.__class__.__name__)
            failures.append(LoadFailure(point.value, f"{exc.__class__.__name__}: {exc}"))
            continue
        found.append(
            PluginInfo(
                name=cls.name,
                version=cls.version,
                description=cls.description,
                author=cls.author,
                module=cls.module,
                supported_targets=tuple(sorted(t.value for t in cls.supported_targets)),
                required_configuration=tuple(cls.required_configuration),
                enabled=cls.name not in disabled,
                method=cls.method,
                entry_point=point.value,
                plugin_class=cls,
            )
        )
    return sorted(found, key=lambda p: p.name), failures
