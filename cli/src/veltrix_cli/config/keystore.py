"""Secrets in the system keyring (Secret Service on Linux, Keychain on macOS, Credential Locker on Windows).

The keyring holds the values; the configuration file only lists the names kept there, so that
`config secret list` can show them without reading them. Entries are named
`veltrix-osint` / `<profile>/<secret name>`.

Nothing here prints or logs a value. A keyring that is locked, absent or refusing gives a
ConfigError with a hint; the file store remains available (`config set secret_store file`).
"""

from typing import Any

import keyring
import keyring.errors

from veltrix_cli.errors import ConfigError

SERVICE = "veltrix-osint"


def backend() -> Any:
    """The keyring backend in use. Tests replace this function with an in-memory backend."""
    return keyring.get_keyring()


def describe() -> tuple[bool, str]:
    """Whether a usable keyring exists, and its backend name (never its content)."""
    try:
        current = backend()
    except Exception as exc:  # a broken keyring configuration can fail in any way
        return False, exc.__class__.__name__
    name = f"{type(current).__module__.removeprefix('keyring.backends.')}.{type(current).__name__}"
    try:
        usable = float(current.priority) > 0
    except Exception:  # some backends compute their priority lazily and fail
        usable = False
    return usable, name


def _entry(profile: str, name: str) -> str:
    return f"{profile}/{name}"


def get(profile: str, name: str) -> str | None:
    try:
        value: str | None = backend().get_password(SERVICE, _entry(profile, name))
    except keyring.errors.KeyringError as exc:
        raise ConfigError(
            "cannot read the secret {name} from the system keyring ({details})",
            hint="Unlock the keyring, or set the secret through VELTRIX_SECRET_*.",
            name=name,
            details=exc.__class__.__name__,
        ) from exc
    return value


def put(profile: str, name: str, value: str) -> None:
    try:
        backend().set_password(SERVICE, _entry(profile, name), value)
    except keyring.errors.KeyringError as exc:
        raise ConfigError(
            "cannot store the secret {name} in the system keyring ({details})",
            hint="Unlock the keyring, or use the file store: `veltrix config set secret_store file`.",
            name=name,
            details=exc.__class__.__name__,
        ) from exc


def delete(profile: str, name: str) -> bool:
    try:
        backend().delete_password(SERVICE, _entry(profile, name))
    except keyring.errors.PasswordDeleteError:
        return False
    except keyring.errors.KeyringError as exc:
        raise ConfigError(
            "cannot remove the secret {name} from the system keyring ({details})",
            name=name,
            details=exc.__class__.__name__,
        ) from exc
    return True
