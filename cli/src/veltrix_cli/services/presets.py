"""Collection presets: named choices of modules and plugins, used with `collect --preset NAME`.

A preset only narrows what a collection runs. It never widens the scope: targets must still be in
the authorized scope, and plugins that contact the targets directly still run only when the scope
authorizes it, so a preset that names one is skipped on a passive scope instead of being refused.

Built-in presets cover common needs; an analyst's own presets are kept in the configuration
profile. A preset of the analyst may not take the name of a built-in one.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from veltrix_cli.config.model import Preset
from veltrix_cli.errors import NotFoundError, ValidationError
from veltrix_cli.modules import MODULES
from veltrix_cli.plugins.registry import PluginInfo

N_ = str  # marks a text for translation where it is shown


@dataclass(frozen=True)
class NamedPreset:
    name: str
    preset: Preset
    builtin: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "kind": N_("builtin") if self.builtin else N_("custom"),
            "description": self.preset.description,
            "modules": list(self.preset.modules),
            "plugins": list(self.preset.plugins),
        }


BUILTIN: dict[str, Preset] = {
    "infrastructure": Preset(
        description=N_(
            "Domains, IP addresses, email configuration and, if the scope allows direct contact, web technologies."
        ),
        modules=["domain", "ip", "email", "technology"],
    ),
    "threat": Preset(
        description=N_(
            "Threat lists and reputation: public lists, GreyNoise, InternetDB, URLhaus, ThreatFox, OTX, VirusTotal."
        ),
        modules=["threat"],
        plugins=["internetdb"],
    ),
    "identity": Preset(
        description=N_("Public accounts carrying a username and the links declared on them."),
        modules=["people", "social"],
    ),
    "files": Preset(
        description=N_("Images and documents added to the investigation, analysed offline."),
        modules=["image", "geo", "document"],
    ),
    "quick": Preset(
        description=N_("DNS, registration (RDAP), reverse DNS and email configuration: fast, no API key."),
        plugins=["dns-records", "rdap-domain", "rdap-ip", "reverse-dns", "email-auth"],
    ),
    "discreet": Preset(
        description=N_(
            "Only DNS, the registries (RDAP), threat lists compared locally and offline file analysis: "
            "no lookup service receives the targets."
        ),
        plugins=[
            "dns-records",
            "rdap-domain",
            "rdap-ip",
            "reverse-dns",
            "email-auth",
            "threat-feeds",
            "image-meta",
            "image-gps",
            "document-meta",
        ],
    ),
}

COLLECTION_MODULES = frozenset(m.name for m in MODULES if m.command is None)


def all_presets(custom: Mapping[str, Preset]) -> list[NamedPreset]:
    return [NamedPreset(n, p, True) for n, p in BUILTIN.items()] + [
        NamedPreset(n, p, False) for n, p in sorted(custom.items())
    ]


def find(name: str, custom: Mapping[str, Preset]) -> NamedPreset:
    if name in BUILTIN:
        return NamedPreset(name, BUILTIN[name], True)
    if name in custom:
        return NamedPreset(name, custom[name], False)
    raise NotFoundError("unknown preset '{name}'", hint="See `veltrix presets list`.", name=name)


def check(preset: Preset, plugins: Sequence[PluginInfo]) -> None:
    """Refuse a preset naming a module or plugin that does not exist."""
    if not preset.modules and not preset.plugins:
        raise ValidationError("a preset needs at least one module or plugin", hint="Give --module or --plugin.")
    for module in preset.modules:
        if module not in COLLECTION_MODULES:
            raise ValidationError(
                "unknown collection module '{module}'",
                hint="Collection modules: {known}.",
                module=module,
                known=", ".join(sorted(COLLECTION_MODULES)),
            )
    installed = {p.name for p in plugins}
    for name in preset.plugins:
        if name not in installed:
            raise ValidationError("no installed plugin named '{name}'", hint="See `veltrix plugins list`.", name=name)


def resolve(named: NamedPreset, plugins: Sequence[PluginInfo]) -> set[str]:
    """The names of the installed plugins a preset selects: those of its modules, and those it names.

    A built-in preset ignores a plugin that is not installed. A preset of the analyst naming a
    plugin that was removed is refused, so that it never runs less than expected without a word.
    """
    if not named.builtin:
        check(named.preset, plugins)
    modules = set(named.preset.modules)
    named_plugins = set(named.preset.plugins)
    return {p.name for p in plugins if p.module in modules or p.name in named_plugins}
