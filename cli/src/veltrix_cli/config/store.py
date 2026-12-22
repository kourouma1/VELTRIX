"""Reading and writing the YAML configuration, and resolving the effective settings."""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError as PydanticValidationError

from veltrix_cli.config.model import SETTABLE_KEYS, ConfigFile, Profile
from veltrix_cli.errors import ConfigError, ValidationError
from veltrix_cli.paths import default_config_file, ensure_private_dir

# An environment-variable prefix, not a secret.
SECRET_ENV_PREFIX = "VELTRIX_SECRET_"  # noqa: S105  # nosec B105
ENV_OVERRIDES = {
    "VELTRIX_OUTPUT": "output",
    "VELTRIX_COLOR": "color",
    "VELTRIX_LOG_LEVEL": "log_level",
    "VELTRIX_DATABASE_URL": "database_url",
}


def _format_errors(error: PydanticValidationError) -> str:
    return "; ".join(f"{'.'.join(str(p) for p in e['loc']) or 'value'}: {e['msg']}" for e in error.errors())


@dataclass(frozen=True)
class EffectiveSettings:
    """Settings in force for this run: active profile, then environment overrides."""

    path: Path
    profile_name: str
    profile: Profile
    overridden: tuple[str, ...]

    def secret(self, name: str) -> str | None:
        return os.environ.get(SECRET_ENV_PREFIX + name.upper()) or self.profile.secrets.get(name)

    def secret_sources(self) -> dict[str, str]:
        names = set(self.profile.secrets)
        names |= {k[len(SECRET_ENV_PREFIX) :].lower() for k in os.environ if k.startswith(SECRET_ENV_PREFIX)}
        return {n: ("env" if os.environ.get(SECRET_ENV_PREFIX + n.upper()) else "file") for n in sorted(names)}


class ConfigStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or Path(os.environ.get("VELTRIX_CONFIG", default_config_file())).expanduser()

    def exists(self) -> bool:
        return self.path.is_file()

    def load(self) -> ConfigFile:
        if not self.exists():
            return ConfigFile()
        try:
            raw = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError("cannot read {path}: {details}", path=self.path, details=exc) from exc
        if not isinstance(raw, dict):
            raise ConfigError("{path}: the top level must be a mapping", path=self.path)
        try:
            return ConfigFile.model_validate(raw)
        except PydanticValidationError as exc:
            raise ConfigError(
                "{path}: {details}",
                hint="Fix the file or run `veltrix config init --force`.",
                path=self.path,
                details=_format_errors(exc),
            ) from exc

    def save(self, config: ConfigFile) -> None:
        ensure_private_dir(self.path.parent)
        data = config.model_dump(mode="json", exclude_defaults=False)
        tmp = self.path.with_suffix(".tmp")
        # Written owner-only: the file can hold API keys.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            yaml.safe_dump(data, handle, sort_keys=False, allow_unicode=True)
        tmp.replace(self.path)

    def effective(self, profile: str | None = None) -> EffectiveSettings:
        config = self.load()
        name = profile or os.environ.get("VELTRIX_PROFILE") or config.active_profile
        if name not in config.profiles:
            raise ConfigError(
                "unknown profile '{name}'",
                hint="Known profiles: {known}.",
                name=name,
                known=", ".join(sorted(config.profiles)),
            )
        data: dict[str, Any] = config.profiles[name].model_dump()
        overridden = []
        for env, key in ENV_OVERRIDES.items():
            if env in os.environ:
                data[key] = os.environ[env]
                overridden.append(key)
        try:
            resolved = Profile.model_validate(data)
        except PydanticValidationError as exc:
            raise ConfigError("environment override: {details}", details=_format_errors(exc)) from exc
        return EffectiveSettings(self.path, name, resolved, tuple(overridden))

    # -- changes -----------------------------------------------------------------------------

    def set_value(self, key: str, value: str, profile: str | None = None) -> ConfigFile:
        if key.startswith("secrets"):
            raise ValidationError("secrets are not set with `config set`", hint="Use `veltrix config secret set NAME`.")
        if key not in SETTABLE_KEYS:
            raise ValidationError(
                "unknown key '{key}'", hint="Settable keys: {known}.", key=key, known=", ".join(SETTABLE_KEYS)
            )
        config = self.load()
        name = profile or config.active_profile
        data = config.profiles.get(name, Profile()).model_dump()
        target = data
        *parents, leaf = key.split(".")
        for part in parents:
            target = target[part]
        target[leaf] = None if (leaf == "database_url" and value == "") else value
        try:
            config.profiles[name] = Profile.model_validate(data)
        except PydanticValidationError as exc:
            raise ValidationError("{key}: {details}", key=key, details=_format_errors(exc)) from exc
        self.save(config)
        return config

    def set_secret(self, name: str, value: str, profile: str | None = None) -> None:
        config = self.load()
        target = profile or config.active_profile
        data = config.profiles.get(target, Profile()).model_dump()
        data["secrets"][name] = value
        try:
            config.profiles[target] = Profile.model_validate(data)
        except PydanticValidationError as exc:
            raise ValidationError(
                "secret name: {details}", hint="Use lowercase letters, digits and _.", details=_format_errors(exc)
            ) from exc
        self.save(config)

    def remove_secret(self, name: str, profile: str | None = None) -> bool:
        config = self.load()
        target = profile or config.active_profile
        removed = config.profiles.get(target, Profile()).secrets.pop(name, None) is not None
        if removed:
            self.save(config)
        return removed

    def use_profile(self, name: str, create: bool = False) -> ConfigFile:
        config = self.load()
        if name not in config.profiles:
            if not create:
                raise ValidationError("unknown profile '{name}'", hint="Add --create to create it.", name=name)
            try:
                config = ConfigFile.model_validate(
                    {**config.model_dump(), "profiles": {**config.model_dump()["profiles"], name: {}}}
                )
            except PydanticValidationError as exc:
                raise ValidationError("profile name: {details}", details=_format_errors(exc)) from exc
        config.active_profile = name
        self.save(config)
        return config

    def set_plugin_enabled(self, name: str, enabled: bool, profile: str | None = None) -> bool:
        """Enable or disable a plugin in a profile. Returns False when nothing changed."""
        config = self.load()
        target = profile or config.active_profile
        current = config.profiles.setdefault(target, Profile())
        disabled = set(current.plugins.disabled)
        before = name in disabled
        if enabled:
            disabled.discard(name)
        else:
            disabled.add(name)
        if (name in disabled) == before:
            return False
        current.plugins.disabled = sorted(disabled)
        self.save(config)
        return True


def mask(value: str) -> str:
    """Show that a secret is set without revealing any part of it."""
    return "********" if value else ""
