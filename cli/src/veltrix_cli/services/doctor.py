"""Environment checks run by `veltrix doctor`."""

import os
import socket
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from veltrix_cli.config import keystore
from veltrix_cli.config.store import ConfigStore
from veltrix_cli.errors import VeltrixError
from veltrix_cli.paths import data_dir, ensure_private_dir
from veltrix_cli.plugins.registry import discover
from veltrix_cli.storage.database import Database


class CheckStatus(StrEnum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"


@dataclass(frozen=True)
class Check:
    name: str
    status: CheckStatus
    detail: str

    def as_dict(self) -> dict[str, str]:
        return {"check": self.name, "status": self.status.value, "detail": self.detail}


def _python() -> Check:
    version = ".".join(str(v) for v in sys.version_info[:3])
    ok = sys.version_info >= (3, 12)
    return Check(
        "python",
        CheckStatus.OK if ok else CheckStatus.FAIL,
        f"Python {version}" + ("" if ok else " (3.12 or later required)"),
    )


def _config(store: ConfigStore, profile: str | None) -> Check:
    if not store.exists():
        return Check(
            "configuration",
            CheckStatus.WARN,
            f"no file at {store.path}: defaults in use (create one with `veltrix config init`)",
        )
    try:
        settings = store.effective(profile)
    except VeltrixError as exc:
        return Check("configuration", CheckStatus.FAIL, exc.message)
    mode = stat.S_IMODE(store.path.stat().st_mode)
    if settings.profile.secrets and mode & 0o077:
        return Check(
            "configuration",
            CheckStatus.FAIL,
            f"{store.path} holds secrets but is readable by others (mode {mode:o}); run chmod 600",
        )
    return Check("configuration", CheckStatus.OK, f"{store.path}, profile '{settings.profile_name}'")


def _data_dir() -> Check:
    path = data_dir()
    try:
        ensure_private_dir(path)
        probe = path / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except OSError as exc:
        return Check("data directory", CheckStatus.FAIL, f"{path} is not writable: {exc.strerror}")
    return Check("data directory", CheckStatus.OK, str(path))


def _database(url: str | None) -> Check:
    try:
        database = Database(url)
        try:
            current, head = database.current_revision(), database.head_revision()
        finally:
            database.close()
    except Exception as exc:  # report any driver or file error as a failed check
        return Check("database", CheckStatus.FAIL, f"cannot open the database: {exc.__class__.__name__}")
    where = database.engine.url.render_as_string(hide_password=True)
    if current is None:
        return Check(
            "database",
            CheckStatus.WARN,
            f"{where}: not initialized yet (created on first use, or `veltrix db upgrade`)",
        )
    if current != head:
        return Check(
            "database", CheckStatus.FAIL, f"{where}: schema {current}, expected {head} (run `veltrix db upgrade`)"
        )
    return Check("database", CheckStatus.OK, f"{where}, schema {current}")


def _plugins(disabled: list[str]) -> Check:
    found, failures = discover(disabled)
    if failures:
        return Check(
            "plugins",
            CheckStatus.WARN,
            f"{len(found)} loaded, {len(failures)} failed to load (see `veltrix plugins list`)",
        )
    if not found:
        return Check("plugins", CheckStatus.WARN, "no collection plugin installed yet")
    return Check("plugins", CheckStatus.OK, f"{len(found)} loaded, {sum(p.enabled for p in found)} enabled")


def _network(timeout: float) -> Check:
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        socket.getaddrinfo("example.org", 443, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        return Check("network", CheckStatus.WARN, f"DNS resolution failed: {exc.__class__.__name__}")
    finally:
        socket.setdefaulttimeout(previous)
    return Check("network", CheckStatus.OK, "DNS resolution works (example.org)")


def _keyring() -> Check:
    usable, name = keystore.describe()
    if usable:
        return Check("keyring", CheckStatus.OK, f"system keyring available ({name})")
    return Check("keyring", CheckStatus.WARN, f"no usable system keyring ({name}): secrets go to the file")


def run_checks(store: ConfigStore, profile: str | None, *, network: bool = False) -> list[Check]:
    checks: list[Callable[[], Check]] = [_python, lambda: _config(store, profile), _data_dir]
    try:
        settings = store.effective(profile)
        url, disabled, timeout = (
            settings.profile.database_url,
            settings.profile.plugins.disabled,
            settings.profile.network.timeout_seconds,
        )
    except VeltrixError:
        url, disabled, timeout = os.environ.get("VELTRIX_DATABASE_URL"), [], 10.0
    checks += [lambda: _database(url), lambda: _plugins(disabled), _keyring]
    if network:
        checks.append(lambda: _network(timeout))
    return [check() for check in checks]
