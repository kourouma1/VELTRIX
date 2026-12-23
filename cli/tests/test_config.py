import stat
from pathlib import Path

import pytest

from conftest import Run
from veltrix_cli.config.store import ConfigStore
from veltrix_cli.exit_codes import ExitCode


def _config_file(root: Path) -> Path:
    return root / "config" / "config.yaml"


def test_init_and_refuse_overwrite(run: Run, isolated: Path) -> None:
    assert run("config", "init").exit_code == 0
    assert stat.S_IMODE(_config_file(isolated).stat().st_mode) == 0o600
    again = run("config", "init")
    assert again.exit_code == ExitCode.VALIDATION
    assert "--force" in again.stderr
    assert run("config", "init", "--force").exit_code == 0


def test_set_and_get(run: Run) -> None:
    assert run("config", "set", "network.timeout_seconds", "5").exit_code == 0
    assert run("config", "get", "network.timeout_seconds").stdout.strip() == "5.0"
    bad = run("config", "set", "network.timeout_seconds", "500")
    assert bad.exit_code == ExitCode.VALIDATION
    assert run("config", "set", "network.retries", "0").exit_code == 0
    assert run("config", "get", "network.retries").stdout.strip() == "0"
    assert run("config", "set", "network.retries", "6").exit_code == ExitCode.VALIDATION
    assert run("config", "set", "nope", "1").exit_code == ExitCode.VALIDATION
    assert run("config", "set", "database_url", "mysql://x").exit_code == ExitCode.VALIDATION


def test_secret_never_printed(run: Run, run_json, isolated: Path) -> None:  # type: ignore[no-untyped-def]
    value = "sk-synthetic-0123456789"
    assert run("config", "secret", "set", "shodan_api_key", "--stdin", stdin=value + "\n").exit_code == 0
    assert stat.S_IMODE(_config_file(isolated).stat().st_mode) == 0o600
    for args in (("config", "show"), ("config", "secret", "list"), ("--json", "config", "show"), ("doctor",)):
        result = run(*args)
        assert value not in result.stdout + result.stderr
    assert run("config", "get", "secrets.shodan_api_key").exit_code == ExitCode.VALIDATION
    assert run("config", "set", "secrets.shodan_api_key", "x").exit_code == ExitCode.VALIDATION
    code, data = run_json("config", "secret", "list")
    assert code == 0 and data == [{"name": "shodan_api_key", "source": "file", "value": "********"}]
    assert run("config", "secret", "remove", "shodan_api_key").exit_code == 0
    assert run("config", "secret", "remove", "shodan_api_key").exit_code == ExitCode.NOT_FOUND


def test_secret_needs_stdin_without_terminal(run: Run) -> None:
    assert run("config", "secret", "set", "shodan_api_key").exit_code == ExitCode.VALIDATION


def test_environment_overrides(run_json, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("VELTRIX_SECRET_CENSYS_TOKEN", "from-env")
    monkeypatch.setenv("VELTRIX_LOG_LEVEL", "error")
    code, data = run_json("config", "show")
    assert code == 0
    assert data["overridden_by_env"] == ["log_level"]
    assert data["settings"]["log_level"] == "error"
    assert ConfigStore().effective().secret("censys_token") == "from-env"
    assert ConfigStore().effective().secret_sources() == {"censys_token": "env"}


def test_invalid_env_override(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VELTRIX_OUTPUT", "xml")
    assert run("config", "show").exit_code == ExitCode.CONFIG


def test_profiles(run: Run, run_json) -> None:  # type: ignore[no-untyped-def]
    assert run("config", "profile", "use", "team").exit_code == ExitCode.VALIDATION
    assert run("config", "profile", "use", "team", "--create").exit_code == 0
    code, data = run_json("config", "profile", "list")
    assert code == 0 and [p["name"] for p in data if p["active"]] == ["team"]
    assert run("--profile", "missing", "config", "show").exit_code == ExitCode.CONFIG


def test_broken_file(run: Run, isolated: Path) -> None:
    path = _config_file(isolated)
    path.parent.mkdir(parents=True)
    path.write_text("profiles: [1, 2]\n", encoding="utf-8")
    result = run("config", "show")
    assert result.exit_code == ExitCode.CONFIG
    assert run("config", "init", "--force").exit_code == 0
    assert run("config", "show").exit_code == 0
