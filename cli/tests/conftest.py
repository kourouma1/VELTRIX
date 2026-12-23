"""Every test runs with its own configuration and data directories: nothing touches the real home."""

import json
import os
from collections.abc import Callable
from pathlib import Path

os.environ["VELTRIX_LANG"] = "en"  # before the commands are defined: tests read the English texts

import keyring.backend
import keyring.errors
import pytest
from typer.testing import CliRunner, Result

from veltrix_cli.app import app
from veltrix_cli.config import keystore


class MemoryKeyring(keyring.backend.KeyringBackend):
    """A keyring in memory. Tests never touch the real system keyring."""

    priority = 0  # unusable by default, so secrets go to the file unless a test opts in

    def __init__(self) -> None:
        super().__init__()
        self.values: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self.values.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.values[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        if self.values.pop((service, username), None) is None:
            raise keyring.errors.PasswordDeleteError(username)


@pytest.fixture(autouse=True)
def memory_keyring(monkeypatch: pytest.MonkeyPatch) -> MemoryKeyring:
    backend = MemoryKeyring()
    monkeypatch.setattr(keystore, "backend", lambda: backend)
    return backend


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in (
        "VELTRIX_CONFIG",
        "VELTRIX_INVESTIGATION",
        "VELTRIX_PROFILE",
        "VELTRIX_OUTPUT",
        "VELTRIX_COLOR",
        "VELTRIX_LOG_LEVEL",
        "VELTRIX_DATABASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VELTRIX_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("VELTRIX_DATA_DIR", str(tmp_path / "data"))
    return tmp_path


Run = Callable[..., Result]


@pytest.fixture
def run() -> Run:
    runner = CliRunner()

    def invoke(*args: str, stdin: str | None = None) -> Result:
        return runner.invoke(app, ["--no-color", *args], input=stdin)

    return invoke


@pytest.fixture
def run_json(run: Run) -> Callable[..., tuple[int, object]]:
    def invoke(*args: str, stdin: str | None = None) -> tuple[int, object]:
        result = run("--json", *args, stdin=stdin)
        return result.exit_code, json.loads(result.stdout) if result.stdout.strip() else None

    return invoke


SCOPE = [
    "-n",
    "Audit example",
    "-p",
    "Engagement ENG-2026-014, written authorization",
    "-t",
    "domain:example.org",
    "-t",
    "203.0.113.0/24",
]
